import hashlib
import secrets
from base64 import urlsafe_b64encode
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
import jwt
from jwt import PyJWK

from app.security import host_is_safe

ALLOWED_ALGS = ("RS256", "ES256")
SCOPES = "openid profile email groups"


class OidcError(Exception):
    pass


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_pkce() -> dict:
    verifier = _b64(secrets.token_bytes(32))
    challenge = _b64(hashlib.sha256(verifier.encode("ascii")).digest())
    return {
        "verifier": verifier,
        "challenge": challenge,
        "state": secrets.token_urlsafe(32),
        "nonce": secrets.token_urlsafe(32),
    }


def _same_host(url: str, issuer: str) -> bool:
    left = (urlsplit(url).hostname or "").lower()
    right = (urlsplit(issuer).hostname or "").lower()
    return bool(left) and left == right


def _require_https(url: str, *, allow_insecure: bool) -> None:
    parts = urlsplit(url)
    if parts.scheme == "http" and allow_insecure:
        return
    if parts.scheme != "https":
        raise OidcError("Die Issuer-Adresse muss mit https beginnen.")


def discover(issuer: str, *, allow_insecure: bool, allow_loopback: bool) -> dict:
    issuer = (issuer or "").strip().rstrip("/")
    _require_https(issuer + "/", allow_insecure=allow_insecure)
    host = urlsplit(issuer).hostname or ""
    if not host_is_safe(host, allow_loopback=allow_loopback):
        raise OidcError("Die Issuer-Adresse ist nicht erlaubt.")
    url = issuer + "/.well-known/openid-configuration"
    try:
        response = httpx.get(url, timeout=10.0, follow_redirects=False)
    except httpx.HTTPError as exc:
        raise OidcError("Die Issuer-Adresse ist nicht erreichbar.") from exc
    if response.status_code != 200:
        raise OidcError("Die Adresse antwortet nicht wie ein OIDC-Anbieter.")
    try:
        meta = response.json()
    except ValueError as exc:
        raise OidcError("Die Discovery-Antwort ist kein JSON.") from exc
    got = str(meta.get("issuer", "")).rstrip("/")
    if got != issuer:
        raise OidcError("Der Anbieter nennt eine andere Issuer-Adresse.")
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        value = str(meta.get(field, ""))
        if not value or not _same_host(value, issuer):
            raise OidcError("Ein OIDC-Endpunkt liegt nicht auf der Issuer-Adresse.")
        _require_https(value, allow_insecure=allow_insecure)
    userinfo = str(meta.get("userinfo_endpoint", ""))
    if userinfo:
        if not _same_host(userinfo, issuer):
            raise OidcError("Der Userinfo-Endpunkt liegt nicht auf der Issuer-Adresse.")
        _require_https(userinfo, allow_insecure=allow_insecure)
    return meta


def authorization_url(meta: dict, *, client_id: str, redirect_uri: str, pkce: dict) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": SCOPES,
        "state": pkce["state"],
        "nonce": pkce["nonce"],
        "code_challenge": pkce["challenge"],
        "code_challenge_method": "S256",
    }
    parts = urlsplit(meta["authorization_endpoint"])
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(params)
    return urlunsplit(parts._replace(query=urlencode(query)))


def exchange_code(meta: dict, *, code: str, redirect_uri: str, client_id: str, client_secret: str, verifier: str) -> dict:
    try:
        response = httpx.post(
            meta["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
            timeout=10.0,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        raise OidcError("Der Token-Endpunkt ist nicht erreichbar.") from exc
    if response.status_code != 200:
        raise OidcError("Pocket ID hat die Anmeldung abgelehnt.")
    try:
        payload = response.json()
    except ValueError as exc:
        raise OidcError("Die Token-Antwort ist kein JSON.") from exc
    if not payload.get("id_token"):
        raise OidcError("Pocket ID hat kein ID-Token geliefert.")
    return payload


def _select_key(token: str, jwks: dict):
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise OidcError("Das ID-Token ist unlesbar.") from exc
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        raise OidcError("Das ID-Token verwendet ein nicht erlaubtes Verfahren.")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise OidcError("Der Schlüsselbund des Anbieters ist leer.")
    kid = header.get("kid")
    chosen = None
    if kid:
        for item in keys:
            if item.get("kid") == kid:
                chosen = item
                break
    elif len(keys) == 1:
        chosen = keys[0]
    if not chosen:
        raise OidcError("Zum ID-Token passt kein Schlüssel.")
    try:
        return PyJWK.from_dict(chosen).key
    except Exception as exc:
        raise OidcError("Der Schlüssel des Anbieters ist unbrauchbar.") from exc


def decode_id_token(token: str, jwks: dict, *, issuer: str, audience: str, nonce: str) -> dict:
    key = _select_key(token, jwks)
    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=list(ALLOWED_ALGS),
            audience=audience,
            issuer=issuer.rstrip("/"),
            leeway=120,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
        )
    except jwt.InvalidTokenError as exc:
        raise OidcError("Das ID-Token ist ungültig.") from exc
    got_nonce = claims.get("nonce")
    if not isinstance(got_nonce, str) or len(got_nonce) != len(nonce) or not secrets.compare_digest(got_nonce, nonce):
        raise OidcError("Die Anmeldung passt nicht zu diesem Browser.")
    if not str(claims.get("sub", "")).strip():
        raise OidcError("Das ID-Token enthält keine Benutzer-ID.")
    return claims


def fetch_jwks(meta: dict) -> dict:
    try:
        response = httpx.get(meta["jwks_uri"], timeout=10.0, follow_redirects=False)
    except httpx.HTTPError as exc:
        raise OidcError("Die Schlüssel des Anbieters sind nicht erreichbar.") from exc
    if response.status_code != 200:
        raise OidcError("Die Schlüssel des Anbieters fehlen.")
    try:
        return response.json()
    except ValueError as exc:
        raise OidcError("Die Schlüssel des Anbieters sind kein JSON.") from exc


def fetch_userinfo(meta: dict, access_token: str) -> dict:
    endpoint = meta.get("userinfo_endpoint")
    if not endpoint or not access_token:
        return {}
    try:
        response = httpx.get(
            endpoint,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10.0,
            follow_redirects=False,
        )
    except httpx.HTTPError:
        return {}
    if response.status_code != 200:
        return {}
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def groups_from(claims: dict) -> list[str]:
    raw = claims.get("groups", [])
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    result = []
    for item in raw:
        text = str(item).strip()
        if text and text not in result and len(text) <= 80:
            result.append(text)
    return result


def display_name(claims: dict) -> str:
    for key in ("name", "preferred_username", "email"):
        value = str(claims.get(key, "")).strip()
        if value:
            return value[:120]
    return str(claims.get("sub", ""))[:12]
