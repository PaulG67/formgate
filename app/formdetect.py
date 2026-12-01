import json
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from app.forms import FIELD_NAME
from app.security import host_is_safe, valid_public_host, valid_upstream

USER_HINTS = ("user", "email", "login", "mail", "account")
CSRF_HINTS = ("csrf", "xsrf", "token", "authenticity", "verification")
TRY_PATHS = ("/login", "/signin", "/sign-in", "/auth/login", "/account/login", "/app/", "/")


class DetectError(Exception):
    pass


class _Unreachable(Exception):
    pass


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        names = {key.lower(): (value or "") for key, value in attrs}
        present = {key.lower() for key, _value in attrs}
        kind = tag.lower()
        if kind == "form":
            self.current = {"action": names.get("action", ""), "fields": []}
            self.forms.append(self.current)
            return
        if kind != "input" or self.current is None:
            return
        self.current["fields"].append(
            {
                "type": names.get("type", "text").lower() or "text",
                "name": names.get("name", "").strip(),
                "value": names.get("value", ""),
                "checked": "checked" in present,
            }
        )


def parse_login_form(html: str) -> dict | None:
    parser = _Forms()
    parser.feed(html or "")
    parser.close()
    for form in parser.forms:
        passwords = [field for field in form["fields"] if field["type"] == "password" and _named(field["name"])]
        if not passwords:
            continue
        password = _best(passwords, ("password", "passwd", "pass"))
        users = [field for field in form["fields"] if _user_score(field) > 0 and _named(field["name"])]
        if not users:
            continue
        username = max(users, key=_user_score)
        csrf = ""
        hidden = [field for field in form["fields"] if field["type"] == "hidden" and _named(field["name"])]
        ranked = sorted(hidden, key=lambda field: _csrf_score(field["name"]), reverse=True)
        if ranked and _csrf_score(ranked[0]["name"]) > 0:
            csrf = ranked[0]["name"]
        extra = {}
        for field in form["fields"]:
            if field["name"] in (username["name"], password["name"], csrf):
                continue
            if field["type"] == "checkbox" and field["checked"] and _named(field["name"]):
                extra[field["name"]] = field["value"] or "1"
                if len(extra) >= 20:
                    break
        return {
            "action": form["action"],
            "username_field": username["name"],
            "password_field": password["name"],
            "csrf_field": csrf,
            "extra_fields": extra,
        }
    return None


def detect_login_form(public_host: str, upstream: str, login_path: str, *, allow_loopback: bool) -> dict:
    host = (public_host or "").strip().lower()
    internal = (upstream or "").strip()
    if not valid_public_host(host) or "://" in host or "/" in host:
        raise DetectError("Trag zuerst die öffentliche Adresse ein, ohne https:// und ohne Pfad.")
    bases = _bases(host, internal)
    if not bases:
        raise DetectError("Die interne Adresse muss mit http:// oder https:// beginnen.")
    paths = _paths(login_path)
    allow = allow_loopback
    found = None
    for base, kind in bases:
        for path in paths:
            try:
                found = _fetch_form(base, path, host, kind, allow_loopback=allow)
            except _Unreachable:
                break
            if found:
                break
        if found:
            break
    if not found:
        raise DetectError(
            "Auf der öffentlichen Adresse und auf der internen Adresse war keine Login-Seite mit Benutzer- und Passwortfeld zu finden."
        )
    extra_raw = json.dumps(found["extra_fields"], ensure_ascii=False, indent=2) if found["extra_fields"] else ""
    summary = _summary(found)
    return {
        "login_path": found["login_path"],
        "username_field": found["username_field"],
        "password_field": found["password_field"],
        "csrf_field": found["csrf_field"],
        "extra_fields": found["extra_fields"],
        "extra_raw": extra_raw,
        "forward_host": found["forward_host"],
        "tls_verify": found["tls_verify"],
        "tls_checked": found["tls_checked"],
        "app_kind": found.get("app_kind") or "form",
        "summary": summary,
    }


def _bases(host: str, upstream: str) -> list[tuple[str, str]]:
    bases = [(f"https://{host}", "public"), (f"http://{host}", "public")]
    if upstream:
        if not valid_upstream(upstream):
            return []
        bases.append((upstream.rstrip("/"), "upstream"))
    return bases


def _paths(login_path: str) -> list[str]:
    given = (login_path or "/login").strip() or "/login"
    if "#" in given:
        given = given.split("#", 1)[0] or "/"
    if not given.startswith("/"):
        given = "/" + given
    paths = []
    for path in (given, *TRY_PATHS):
        if path not in paths:
            paths.append(path)
    return paths


def _fetch_form(base: str, path: str, public_host: str, kind: str, *, allow_loopback: bool) -> dict | None:
    root = urlsplit(base)
    hostname = root.hostname or ""
    if not host_is_safe(hostname, allow_loopback=allow_loopback):
        return None
    url = base + path
    public_header = public_host if kind == "upstream" else ""
    attempts = [(True, "")]
    if public_header:
        attempts.append((True, public_header))
    if root.scheme == "https":
        attempts.extend([(False, ""), (False, public_header)] if public_header else [(False, "")])
    seen = set()
    unreachable = 0
    tried = 0
    for verify, host_header in attempts:
        key = (verify, host_header)
        if key in seen:
            continue
        seen.add(key)
        tried += 1
        try:
            page = _read(url, verify=verify and root.scheme == "https", host_header=host_header, allow_loopback=allow_loopback)
        except _Unreachable:
            unreachable += 1
            continue
        if not page:
            continue
        parsed = parse_login_form(page["body"])
        final = urlsplit(page["url"])
        shared = {
            "forward_host": "public" if host_header else "upstream",
            "tls_verify": bool(kind == "upstream" and verify and root.scheme == "https"),
            "tls_checked": kind == "upstream",
            "where": page["url"],
            "cookies": page["cookies"],
        }
        if parsed:
            return {
                "login_path": final.path or path,
                "username_field": parsed["username_field"],
                "password_field": parsed["password_field"],
                "csrf_field": parsed["csrf_field"],
                "extra_fields": parsed["extra_fields"],
                "action": parsed["action"],
                "app_kind": "form",
                **shared,
            }
        if _looks_like_navidrome(page["body"]):
            return {
                "login_path": _navidrome_login_path(page["body"]),
                "username_field": "username",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {"formgate_login": "navidrome"},
                "action": "/auth/login",
                "app_kind": "navidrome",
                **shared,
                "cookies": [],
            }
    if tried and unreachable == tried:
        raise _Unreachable()
    return None


def _read(url: str, *, verify: bool, host_header: str, allow_loopback: bool) -> dict | None:
    current = url
    try:
        with httpx.Client(timeout=httpx.Timeout(3.0, read=5.0), follow_redirects=False, verify=verify) as client:
            for _hop in range(4):
                parts = urlsplit(current)
                if parts.scheme not in ("http", "https") or not host_is_safe(parts.hostname or "", allow_loopback=allow_loopback):
                    return None
                headers = {"Host": host_header} if host_header else {}
                try:
                    response = client.get(current, headers=headers)
                except httpx.HTTPError as exc:
                    raise _Unreachable from exc
                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("location", "")
                    nxt = urljoin(str(response.url), location)
                    target = urlsplit(nxt)
                    if (target.hostname or "").lower() != (parts.hostname or "").lower():
                        return None
                    current = nxt
                    continue
                if response.status_code >= 400:
                    return None
                body = response.content[:1_000_000].decode("utf-8", errors="replace")
                if _looks_like_formgate(body):
                    return None
                return {"url": str(response.url), "body": body, "cookies": _cookie_names(response)}
    except httpx.HTTPError as exc:
        raise _Unreachable from exc
    return None


def _cookie_names(response: httpx.Response) -> list[str]:
    names = []
    headers = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
    for header in headers:
        name = header.split("=", 1)[0].strip()
        if _named(name) and name not in names:
            names.append(name)
    return names


def _looks_like_navidrome(body: str) -> bool:
    text = body.lower()
    return "navidrome" in text and ("__app_config__" in text or 'id="root"' in text)


def _navidrome_login_path(body: str) -> str:
    compact = body.replace("\\", "").replace(" ", "")
    if '"firstTime":true' in compact:
        return "/auth/createAdmin"
    return "/auth/login"


def _looks_like_formgate(body: str) -> bool:
    text = body.lower()
    return "/_formgate/" in text or "pocket id" in text and "formgate" in text


def _summary(found: dict) -> str:
    if found.get("app_kind") == "navidrome":
        return (
            f"Navidrome erkannt: {found['where']}. "
            "Die Seite hat kein HTML-Formular. Die Anmeldung geht als JSON an "
            f"{found['login_path']}. Benutzer-Feld username, Passwort-Feld password. "
            "FormGate meldet dich an und setzt die Sitzung im Browser. "
            "Das Zusatzfeld formgate_login muss stehen bleiben. Erfolgs-Cookie bleibt leer."
        )
    parts = [
        f"Login-Seite gelesen: {found['where']}.",
        f"Benutzer-Feld {found['username_field']}, Passwort-Feld {found['password_field']}.",
    ]
    if found["csrf_field"]:
        parts.append(f"CSRF-Feld {found['csrf_field']}.")
    else:
        parts.append("Kein CSRF-Feld gefunden. Versteckte Felder schickt FormGate trotzdem mit.")
    if found["extra_fields"]:
        parts.append("Zusatzfelder: " + ", ".join(found["extra_fields"]) + ".")
    if found["forward_host"] == "public":
        parts.append("Die Seite erscheint mit dem öffentlichen Host-Header.")
    else:
        parts.append("Host-Header bleibt die interne Adresse.")
    if not found["tls_checked"]:
        parts.append("TLS der internen Adresse bleibt, wie es im Formular steht. Die Login-Seite kam über die öffentliche Adresse.")
    elif found["tls_verify"]:
        parts.append("Das TLS-Zertifikat der internen Adresse ist gültig und wird geprüft.")
    else:
        parts.append("TLS-Prüfung ist aus, weil die interne Adresse über http kommt oder das Zertifikat ungültig ist.")
    if found["cookies"]:
        parts.append(
            "Erfolgs-Cookie bleibt leer. Die Login-Seite setzt schon "
            + ", ".join(found["cookies"])
            + ". Das ist noch kein Nachweis einer Anmeldung."
        )
    else:
        parts.append("Erfolgs-Cookie bleibt leer. Erfolg ist eine Weiterleitung weg von der Login-Seite.")
    if found["action"] and found["action"] not in (found["login_path"], "."):
        parts.append(f"Das Formular selbst sendet an {found['action']}.")
    return " ".join(parts)


def _named(name: str) -> bool:
    return bool(FIELD_NAME.match(name or ""))


def _user_score(field: dict) -> int:
    if field["type"] in ("password", "hidden", "submit", "button", "checkbox", "radio", "file", "image"):
        return -1
    name = field["name"].lower()
    score = 1 if field["type"] in ("text", "email", "tel", "search") else 0
    if field["type"] == "email":
        score += 3
    if any(hint in name for hint in USER_HINTS):
        score += 5
    return score


def _csrf_score(name: str) -> int:
    low = name.lower()
    return sum(3 if hint in low else 0 for hint in CSRF_HINTS)


def _best(fields: list[dict], hints: tuple[str, ...]) -> dict:
    def rank(field: dict) -> int:
        name = field["name"].lower()
        return sum(2 if hint in name else 0 for hint in hints)

    return max(fields, key=rank)
