import json
import re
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
        self.loose = []

    def handle_starttag(self, tag, attrs):
        names = {key.lower(): (value or "") for key, value in attrs}
        present = {key.lower() for key, _value in attrs}
        kind = tag.lower()
        if kind == "form":
            self.current = {"action": names.get("action", ""), "fields": []}
            self.forms.append(self.current)
            return
        if kind != "input":
            return
        field = {
            "type": names.get("type", "text").lower() or "text",
            "name": names.get("name", "").strip(),
            "value": names.get("value", ""),
            "checked": "checked" in present,
        }
        if self.current is None:
            self.loose.append(field)
            return
        self.current["fields"].append(field)


def parse_login_form(html: str) -> dict | None:
    parser = _Forms()
    parser.feed(html or "")
    parser.close()
    for form in parser.forms:
        found = _login_from_fields(form)
        if found:
            return found
    if parser.loose:
        return _login_from_fields({"action": "", "fields": parser.loose})
    return None


def _login_from_fields(form: dict) -> dict | None:
    passwords = [field for field in form["fields"] if field["type"] == "password" and _named(field["name"])]
    if not passwords:
        return None
    password = _best(passwords, ("password", "passwd", "pass"))
    users = [field for field in form["fields"] if _user_score(field) > 0 and _named(field["name"])]
    if not users:
        return None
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


def detect_login_form(public_host: str, upstream: str, login_path: str, *, allow_loopback: bool, progress=None, choice: str = "") -> dict:
    def report(message: str) -> None:
        if progress:
            progress(message)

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
    picked = (choice or "").strip().lower()
    for base, kind in bases:
        label = "Öffentliche Adresse" if kind == "public" else "Interne Adresse"
        report(f"{label} wird gelesen: {base}")
        try:
            seerr = _seerr_on_base(base, kind, host, allow, report, picked)
        except _Unreachable:
            report(f"{base} ist nicht erreichbar.")
            continue
        if seerr:
            found = seerr
            break
        try:
            grimmory = _grimmory_on_base(base, kind, host, allow, report)
        except _Unreachable:
            report(f"{base} ist nicht erreichbar.")
            continue
        if grimmory:
            found = grimmory
            break
        try:
            homarr = _homarr_on_base(base, kind, host, allow, report, picked)
        except _Unreachable:
            report(f"{base} ist nicht erreichbar.")
            continue
        if homarr:
            found = homarr
            break
        for path in paths:
            try:
                found = _fetch_form(base, path, host, kind, allow_loopback=allow, progress=report)
            except _Unreachable:
                report(f"{base} ist nicht erreichbar.")
                break
            if found:
                break
        if found:
            break
    if not found:
        raise DetectError(
            "Auf der öffentlichen Adresse und auf der internen Adresse war kein Login zu finden, weder als Formular noch im Skript der Seite."
        )
    if found.get("app_kind") == "choice":
        summary = _summary(found)
        return {
            "login_path": login_path or "/login",
            "username_field": "username",
            "password_field": "password",
            "csrf_field": "",
            "extra_fields": {},
            "extra_raw": "",
            "forward_host": found["forward_host"],
            "tls_verify": found["tls_verify"],
            "tls_checked": found["tls_checked"],
            "app_kind": "choice",
            "choices": found["choices"],
            "summary": summary,
        }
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
        "choices": [],
        "success_cookie": found.get("success_cookie") or "",
        "summary": summary,
    }


_SEERR_METHODS = {
    "plex": ("Plex", "Das Plex-Konto. FormGate meldet sich bei Plex an und öffnet damit Seerr."),
    "jellyfin": ("Jellyfin", "Benutzername und Passwort von Jellyfin."),
    "emby": ("Emby", "Benutzername und Passwort von Emby."),
    "local": ("E-Mail und Passwort", "Das lokale Konto von Seerr."),
}


def _seerr_on_base(base: str, kind: str, public_host: str, allow_loopback: bool, progress, choice: str):
    root = urlsplit(base)
    if not host_is_safe(root.hostname or "", allow_loopback=allow_loopback):
        return None
    host_header = public_host if kind == "upstream" else ""
    page = _read(
        base.rstrip("/") + "/api/v1/settings/public",
        verify=root.scheme == "https",
        host_header=host_header,
        allow_loopback=allow_loopback,
        progress=progress,
    )
    if not page:
        return None
    try:
        settings = json.loads(page["body"])
    except ValueError:
        return None
    if not isinstance(settings, dict) or "mediaServerType" not in settings:
        return None
    if "localLogin" not in settings and "mediaServerLogin" not in settings:
        return None
    methods = _seerr_methods(settings)
    if not methods:
        return None
    shared = {
        "forward_host": "public" if host_header else "upstream",
        "tls_verify": bool(kind == "upstream" and root.scheme == "https"),
        "tls_checked": kind == "upstream",
        "where": page["url"],
        "cookies": [],
    }
    if choice:
        if choice not in methods:
            raise DetectError("Diese Anmeldung wird von der Seite nicht angeboten.")
        if progress:
            progress(_SEERR_METHODS[choice][0] + " wird eingetragen.")
        return _seerr_profile(choice, settings, shared)
    if len(methods) == 1:
        if progress:
            progress(_SEERR_METHODS[methods[0]][0] + " wird eingetragen.")
        return _seerr_profile(methods[0], settings, shared)
    labels = ", ".join(_SEERR_METHODS[item][0] for item in methods)
    if progress:
        progress("Mehrere Anmeldungen gefunden: " + labels + ".")
    return {
        "app_kind": "choice",
        "choices": [{"id": item, "label": _SEERR_METHODS[item][0], "hint": _SEERR_METHODS[item][1]} for item in methods],
        **shared,
    }


def _seerr_methods(settings: dict) -> list[str]:
    methods = []
    try:
        server = int(settings.get("mediaServerType") or 0)
    except (TypeError, ValueError):
        server = 0
    media_on = bool(settings.get("mediaServerLogin", True))
    if media_on and server == 1:
        methods.append("plex")
    elif media_on and server == 2:
        methods.append("jellyfin")
    elif media_on and server == 3:
        methods.append("emby")
    if settings.get("localLogin"):
        methods.append("local")
    return methods


def _seerr_profile(method: str, settings: dict, shared: dict) -> dict:
    if method == "plex":
        profile = {
            "login_path": "/api/v1/auth/plex",
            "username_field": "username",
            "password_field": "password",
            "csrf_field": "",
            "extra_fields": {"formgate_login": "plex"},
            "success_cookie": "connect.sid",
            "app_kind": "plex",
            "action": "/api/v1/auth/plex",
        }
    elif method == "local":
        profile = {
            "login_path": "/api/v1/auth/local",
            "username_field": "email",
            "password_field": "password",
            "csrf_field": "",
            "extra_fields": {"formgate_login": "json"},
            "success_cookie": "connect.sid",
            "app_kind": "json",
            "action": "/api/v1/auth/local",
        }
    else:
        extra = {"formgate_login": "json"}
        host = str(settings.get("jellyfinHost") or "").strip()
        if host:
            extra["formgate_body"] = json.dumps({"hostname": host}, ensure_ascii=False)
        path = "/api/v1/auth/jellyfin"
        profile = {
            "login_path": path,
            "username_field": "username",
            "password_field": "password",
            "csrf_field": "",
            "extra_fields": extra,
            "success_cookie": "connect.sid",
            "app_kind": "json",
            "action": path,
        }
    profile.update(shared)
    return profile


def _grimmory_on_base(base: str, kind: str, public_host: str, allow_loopback: bool, progress):
    root = urlsplit(base)
    if not host_is_safe(root.hostname or "", allow_loopback=allow_loopback):
        return None
    host_header = public_host if kind == "upstream" else ""
    settings_page = _read(
        base.rstrip("/") + "/api/v1/public-settings",
        verify=root.scheme == "https",
        host_header=host_header,
        allow_loopback=allow_loopback,
        progress=progress,
    )
    if not settings_page:
        return None
    try:
        settings = json.loads(settings_page["body"])
    except ValueError:
        return None
    if not isinstance(settings, dict) or "oidcEnabled" not in settings or "remoteAuthEnabled" not in settings:
        return None
    health_page = _read(
        base.rstrip("/") + "/api/v1/healthcheck",
        verify=root.scheme == "https",
        host_header=host_header,
        allow_loopback=allow_loopback,
        progress=progress,
    )
    if not health_page:
        return None
    try:
        health = json.loads(health_page["body"])
    except ValueError:
        return None
    data = health.get("data") if isinstance(health, dict) else None
    if not isinstance(data, dict) or data.get("status") != "UP":
        return None
    if settings.get("oidcForceOnlyMode") is True:
        raise DetectError("Grimmory lässt nur die Anmeldung über den Identitätsanbieter zu. Die kann FormGate nicht ausfüllen.")
    if progress:
        progress("Grimmory erkannt. Benutzername und Passwort werden eingetragen.")
    store = json.dumps(
        [
            ["accessToken_Internal", "accessToken"],
            ["refreshToken_Internal", "refreshToken"],
            ["authenticationIsDefaultPassword_Internal", "isDefaultPassword"],
        ],
        separators=(",", ":"),
    )
    return {
        "login_path": "/api/v1/auth/login",
        "username_field": "username",
        "password_field": "password",
        "csrf_field": "",
        "extra_fields": {
            "formgate_login": "json",
            "formgate_token": "accessToken",
            "formgate_header": "Authorization",
            "formgate_prefix": "Bearer",
            "formgate_store": store,
        },
        "success_cookie": "",
        "app_kind": "json",
        "action": "/api/v1/auth/login",
        "forward_host": "public" if host_header else "upstream",
        "tls_verify": bool(kind == "upstream" and root.scheme == "https"),
        "tls_checked": kind == "upstream",
        "where": settings_page["url"],
        "cookies": [],
    }


_HOMARR_METHODS = {
    "credentials": ("Benutzername und Passwort", "Das lokale Konto von Homarr."),
    "ldap": ("LDAP", "Benutzername und Passwort aus dem Verzeichnis von Homarr."),
}


def _homarr_on_base(base: str, kind: str, public_host: str, allow_loopback: bool, progress, choice: str):
    root = urlsplit(base)
    if not host_is_safe(root.hostname or "", allow_loopback=allow_loopback):
        return None
    host_header = public_host if kind == "upstream" else ""
    page = _read(
        base.rstrip("/") + "/api/auth/providers",
        verify=root.scheme == "https",
        host_header=host_header,
        allow_loopback=allow_loopback,
        progress=progress,
    )
    if not page:
        return None
    try:
        providers = json.loads(page["body"])
    except ValueError:
        return None
    if not isinstance(providers, dict):
        return None
    offered = []
    external = False
    for key, item in providers.items():
        if not isinstance(item, dict):
            continue
        kind_name = str(item.get("type") or "")
        ident = str(item.get("id") or key)
        if kind_name == "credentials" and ident in _HOMARR_METHODS and ident not in offered:
            offered.append(ident)
        elif kind_name in ("oidc", "oauth"):
            external = True
    if not offered and not external:
        return None
    pages = _auth_pages(base, root, host_header, allow_loopback, progress)
    known = any(_mentions_homarr(item) for item in pages)
    if not known and not pages:
        return None
    if not offered:
        if known:
            raise DetectError("Homarr lässt nur die Anmeldung über den Identitätsanbieter zu. Die kann FormGate nicht ausfüllen.")
        return None
    texts = [item["body"] for item in pages]
    fields = _discover_login_fields(texts)
    if not fields and not known:
        if progress:
            progress("Skripte der Anmeldung werden gelesen.")
        texts.extend(_auth_script_texts(pages, root, host_header, allow_loopback, progress))
        fields = _discover_login_fields(texts)
    if not fields:
        if not known:
            return None
        fields = ("name", "password")
    ordered = [item for item in ("credentials", "ldap") if item in offered]
    shared = {
        "forward_host": "public" if host_header else "upstream",
        "tls_verify": bool(kind == "upstream" and root.scheme == "https"),
        "tls_checked": kind == "upstream",
        "where": page["url"],
        "cookies": [],
    }
    kind_label = "homarr" if known else "authjs"
    if choice:
        if choice.startswith("/"):
            return None
        if choice not in ordered:
            raise DetectError("Diese Anmeldung wird von der Seite nicht angeboten.")
        if progress:
            progress("Anmeldung erkannt. " + _HOMARR_METHODS[choice][0] + " wird eingetragen.")
        return _homarr_profile(choice, shared, fields[0], fields[1], kind_label)
    if len(ordered) == 1:
        if progress:
            progress("Anmeldung erkannt. " + _HOMARR_METHODS[ordered[0]][0] + " wird eingetragen.")
        return _homarr_profile(ordered[0], shared, fields[0], fields[1], kind_label)
    labels = ", ".join(_HOMARR_METHODS[item][0] for item in ordered)
    if progress:
        progress("Mehrere Anmeldungen gefunden: " + labels + ".")
    return {
        "app_kind": "choice",
        "choices": [{"id": item, "label": _HOMARR_METHODS[item][0], "hint": _HOMARR_METHODS[item][1]} for item in ordered],
        **shared,
    }


def _mentions_homarr(page: dict) -> bool:
    if "homarr" in (page.get("body") or "").lower():
        return True
    return any("homarr" in name.lower() for name in page.get("cookies") or [])


def _auth_pages(base: str, root, host_header: str, allow_loopback: bool, progress) -> list:
    verify = root.scheme == "https"
    pages = []
    seen = set()
    for path in ("/", "/auth/login", "/login", "/signin", "/api/auth/signin", "/api/auth/csrf"):
        if path in seen:
            continue
        seen.add(path)
        page = _read(
            base.rstrip("/") + path,
            verify=verify,
            host_header=host_header,
            allow_loopback=allow_loopback,
            progress=progress,
        )
        if page:
            pages.append(page)
    return pages


def _auth_script_texts(pages: list, root, host_header: str, allow_loopback: bool, progress) -> list[str]:
    verify = root.scheme == "https"
    urls = []
    for page in pages:
        reader = _Scripts()
        reader.feed(page.get("body") or "")
        reader.close()
        for src in reader.srcs:
            absolute = _same_host_script(page.get("url") or "", src)
            if absolute and absolute not in urls:
                urls.append(absolute)
    texts = []
    for script_url in urls[:8]:
        if progress:
            progress(f"Skript {urlsplit(script_url).path or script_url} wird gelesen.")
        try:
            loaded = _read(
                script_url,
                verify=verify,
                host_header=host_header,
                allow_loopback=allow_loopback,
                limit=3_000_000,
                progress=progress,
            )
        except _Unreachable:
            continue
        if loaded:
            texts.append(loaded["body"])
    return texts


def _discover_login_fields(texts: list[str]) -> tuple[str, str] | None:
    for text in texts:
        parsed = parse_login_form(text)
        if parsed:
            return parsed["username_field"], parsed["password_field"]
    for text in texts:
        found = _fields_from_signin(text)
        if found:
            return found
    return None


def _fields_from_signin(text: str) -> tuple[str, str] | None:
    for match in _SIGNIN_CALL_RE.finditer(text or ""):
        found = _pair_from_signin_body(match.group(1))
        if found:
            return found
    for match in _PASS_KEY_RE.finditer(text or ""):
        start = max(0, match.start() - 180)
        end = min(len(text), match.end() + 180)
        found = _pair_from_keys(text[start:end])
        if found:
            return found
    return None


def _pair_from_signin_body(text: str) -> tuple[str, str] | None:
    found = _pair_from_keys(text)
    if found:
        return found
    names = re.findall(r"(?<![\w.])([A-Za-z_][A-Za-z0-9_]{0,40})", text or "")
    users = [item for item in names if item.lower() in ("username", "user", "email", "login", "mail", "account", "name")]
    passwords = [item for item in names if item.lower() in ("password", "passwd", "pass", "pwd")]
    if not users or not passwords:
        return None
    username = max(users, key=_user_rank)
    password = max(passwords, key=lambda name: _hint_rank(name, ("password", "passwd", "pass", "pwd")))
    if not _named(username) or not _named(password):
        return None
    return username, password


def _pair_from_keys(text: str) -> tuple[str, str] | None:
    keys = [item.group(1) for item in _USER_KEY_RE.finditer(text)]
    passwords = [item.group(1) for item in _PASS_KEY_RE.finditer(text)]
    if not keys or not passwords:
        return None
    username = max(keys, key=_user_rank)
    password = max(passwords, key=lambda name: _hint_rank(name, ("password", "passwd", "pass", "pwd")))
    if not _named(username) or not _named(password):
        return None
    return username, password


def _homarr_profile(provider: str, shared: dict, username: str = "name", password: str = "password", kind_label: str = "homarr") -> dict:
    path = "/api/auth/callback/" + provider
    return {
        "login_path": path,
        "username_field": username,
        "password_field": password,
        "csrf_field": "",
        "extra_fields": {
            "formgate_login": "homarr" if kind_label == "homarr" else "authjs",
            "formgate_provider": provider,
        },
        "success_cookie": "",
        "app_kind": "homarr" if kind_label == "homarr" else "authjs",
        "action": path,
        **shared,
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


def _fetch_form(base: str, path: str, public_host: str, kind: str, *, allow_loopback: bool, progress=None) -> dict | None:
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
            page = _read(
                url,
                verify=verify and root.scheme == "https",
                host_header=host_header,
                allow_loopback=allow_loopback,
                progress=progress,
            )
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
        if progress and page.get("url"):
            progress(f"Antwort von {page['url']}.")
        if parsed and not _form_action_is_empty(parsed):
            if progress:
                progress("HTML-Formular mit Benutzer und Passwort erkannt.")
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
            if progress:
                progress("Navidrome erkannt.")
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
        if parsed and progress:
            progress("Das Formular schickt selbst nichts. Die Anmeldung wird im Skript gesucht.")
        scripted = _script_login_on_page(
            page,
            verify=verify and root.scheme == "https",
            host_header=host_header,
            allow_loopback=allow_loopback,
            progress=progress,
        )
        if scripted:
            if progress:
                progress("Anmeldung im Skript erkannt.")
            return {
                "login_path": scripted["login_path"],
                "username_field": scripted["username_field"],
                "password_field": scripted["password_field"],
                "csrf_field": "",
                "extra_fields": scripted["extra_fields"],
                "action": scripted["login_path"],
                "app_kind": "json",
                **shared,
                "cookies": [],
            }
        if parsed:
            if progress:
                progress("HTML-Formular mit Benutzer und Passwort erkannt.")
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
    if tried and unreachable == tried:
        raise _Unreachable()
    return None


def _read(url: str, *, verify: bool, host_header: str, allow_loopback: bool, limit: int = 1_000_000, progress=None) -> dict | None:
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
                body = response.content[:limit].decode("utf-8", errors="replace")
                if _looks_like_formgate(body):
                    if progress:
                        progress("Die Antwort kommt von FormGate selbst.")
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


_PATH_RE = re.compile(r"""['"`](/(?:[^'"`\s?#]{1,120}))['"`]""")
_USER_KEY_RE = re.compile(r"""['"]?(username|user|email|login|mail|account|name)['"]?\s*:""")
_QUOTED_USER_RE = re.compile(r"""['"](username|user|email|login|mail|account|name)['"]""")
_QUOTED_PASS_RE = re.compile(r"""['"](password|passwd|pass|pwd)['"]""")
_SIGNIN_CALL_RE = re.compile(r"""signIn\(\s*['"][A-Za-z0-9_-]+['"]\s*,\s*\{([^{}]{0,600})\}""", re.I)
_IMPORT_RE = re.compile(r"""(?:import\s*\(\s*|from\s*)['"](\.?\.?/[^'"]{1,160})['"]""")
_PASS_KEY_RE = re.compile(r"""['"]?(password|passwd|pass|pwd)['"]?\s*:""")
_STORE_RE = re.compile(
    r"""localStorage\.setItem\(\s*(['"])([^'"]+)\1\s*,\s*(?:([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)|(['"])([^'"]*)\5)"""
)
_HEADER_RE = re.compile(r"""['"]((?:Authorization)|(?:X-[A-Za-z0-9-]{2,48}))['"]""")
_TOKEN_FIELDS = ("access_token", "id_token", "token", "jwt", "sessiontoken", "session")


class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.srcs = []
        self.inline = []
        self._chunks = []
        self._capture = False

    def handle_starttag(self, tag, attrs):
        names = {key.lower(): value or "" for key, value in attrs}
        kind = tag.lower()
        if kind == "link" and "modulepreload" in names.get("rel", "").lower():
            href = names.get("href", "").strip()
            if href:
                self.srcs.append(href)
            return
        if kind != "script":
            return
        src = names.get("src", "").strip()
        if src:
            self.srcs.append(src)
            return
        self._capture = True
        self._chunks = []

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._capture:
            self.inline.append("".join(self._chunks))
            self._capture = False

    def handle_data(self, data):
        if self._capture:
            self._chunks.append(data)


def parse_script_login(text: str) -> dict | None:
    best = None
    for match in _PATH_RE.finditer(text or ""):
        path = _plain_login_path(match.group(1))
        if not path:
            continue
        start = max(0, match.start() - 2000)
        end = min(len(text), match.end() + 4000)
        window = text[start:end]
        if not _window_is_login(window):
            continue
        users = [item.group(1) for item in _USER_KEY_RE.finditer(window)] or [
            item.group(1) for item in _QUOTED_USER_RE.finditer(window)
        ]
        passwords = [item.group(1) for item in _PASS_KEY_RE.finditer(window)] or [
            item.group(1) for item in _QUOTED_PASS_RE.finditer(window)
        ]
        if not users or not passwords:
            continue
        username = max(users, key=_user_rank)
        password = max(passwords, key=lambda name: _hint_rank(name, ("password", "passwd", "pass", "pwd")))
        store = _storage_pairs(window)
        token_field = _token_field(store)
        header, prefix = _auth_header(text, match.start())
        low = window.lower()
        score = _path_score(path) + (4 if "json.stringify" in low else 0) + (3 if "fetch(" in low else 0)
        if "csrf" in path.lower() and not any(word in path.lower() for word in ("login", "signin", "callback")):
            score -= 6
        if header:
            score += 2
        content = ""
        if ("application/x-www-form-urlencoded" in low or "urlsearchparams" in low) and "json.stringify" not in low:
            content = "form"
        csrf_url, csrf_field = _csrf_prefetch(window)
        found = {
            "login_path": path,
            "username_field": username,
            "password_field": password,
            "token_field": token_field,
            "header": header,
            "prefix": prefix,
            "store": store,
            "content": content,
            "csrf_url": csrf_url,
            "csrf_field": csrf_field,
            "score": score,
        }
        if best is None or found["score"] > best["score"]:
            best = found
    if not best:
        return None
    return best


def _script_login_on_page(page: dict, *, verify: bool, host_header: str, allow_loopback: bool, progress=None) -> dict | None:
    body = page.get("body") or ""
    reader = _Scripts()
    reader.feed(body)
    reader.close()
    texts = list(reader.inline)
    found = _best_script(texts)
    if found:
        return _json_extra(found)
    urls = []
    for src in reader.srcs:
        absolute = _same_host_script(page.get("url") or "", src)
        if absolute and absolute not in urls:
            urls.append(absolute)
    if not urls:
        return None
    if progress:
        progress("Skripte der Seite werden gelesen.")
    urls.sort(key=_script_rank, reverse=True)
    pending = list(urls[:12])
    seen = set(pending)
    best = None
    reads = 0
    while pending and reads < 16:
        script_url = pending.pop(0)
        reads += 1
        if progress:
            progress(f"Skript {urlsplit(script_url).path or script_url} wird gelesen.")
        try:
            loaded = _read(
                script_url,
                verify=verify,
                host_header=host_header,
                allow_loopback=allow_loopback,
                limit=3_000_000,
            )
        except _Unreachable:
            continue
        if not loaded:
            continue
        found = parse_script_login(loaded["body"])
        if found and (best is None or found.get("score", 0) > best.get("score", 0)):
            best = found
        if reads <= 4:
            for extra in _import_urls(script_url, loaded["body"]):
                if extra not in seen:
                    seen.add(extra)
                    pending.append(extra)
    if not best:
        return None
    best.pop("score", None)
    return _json_extra(best)


def _json_extra(found: dict) -> dict:
    extra = {"formgate_login": "json"}
    if found.get("token_field"):
        extra["formgate_token"] = found["token_field"]
    if found.get("header"):
        extra["formgate_header"] = found["header"]
        if found.get("prefix"):
            extra["formgate_prefix"] = found["prefix"]
    if found.get("store"):
        extra["formgate_store"] = json.dumps(found["store"], ensure_ascii=False, separators=(",", ":"))
    if found.get("content") == "form":
        extra["formgate_content"] = "form"
    if found.get("csrf_url") and found.get("csrf_field") and _named(found["csrf_field"]):
        extra["formgate_csrf_url"] = found["csrf_url"]
        extra["formgate_csrf_field"] = found["csrf_field"]
    return {
        "login_path": found["login_path"],
        "username_field": found["username_field"],
        "password_field": found["password_field"],
        "extra_fields": extra,
    }


def _best_script(texts: list[str]) -> dict | None:
    best = None
    for text in texts:
        found = parse_script_login(text)
        if not found:
            continue
        if best is None or found.get("score", 0) > best.get("score", 0):
            best = found
    if best:
        best.pop("score", None)
    return best


def _plain_login_path(path: str) -> str:
    clean = (path or "").split("?", 1)[0].split("#", 1)[0]
    if not clean.startswith("/") or clean.startswith("//") or ".." in clean.split("/"):
        return ""
    if len(clean) > 120 or any(ch in clean for ch in "\r\n\x00\\ "):
        return ""
    low = clean.lower()
    if not any(word in low for word in ("login", "signin", "sign-in", "auth", "session", "token", "authenticate")):
        return ""
    return clean


def _window_is_login(window: str) -> bool:
    has_user = _USER_KEY_RE.search(window) or _QUOTED_USER_RE.search(window)
    has_pass = _PASS_KEY_RE.search(window) or _QUOTED_PASS_RE.search(window)
    if not has_user or not has_pass:
        return False
    low = window.lower()
    return "json.stringify" in low or "fetch(" in low or "xmlhttprequest" in low or "axios" in low or ("post" in low and "method" in low)


def _storage_pairs(window: str) -> list:
    pairs = []
    seen = set()
    for match in _STORE_RE.finditer(window):
        key = match.group(2)
        prop = match.group(4) or ""
        literal = match.group(6)
        if not _named(key) or key in seen:
            continue
        if prop and _named(prop):
            pairs.append([key, prop])
            seen.add(key)
        elif literal is not None and _keep_literal(key, literal):
            pairs.append([key, "=" + literal])
            seen.add(key)
        if len(pairs) >= 12:
            break
    return pairs


def _keep_literal(key: str, value: str) -> bool:
    low = key.lower()
    if len(value) > 80 or any(ch in value for ch in "\r\n"):
        return False
    return any(word in low for word in ("auth", "token", "session", "login"))


def _token_field(store: list) -> str:
    props = [pair[1] for pair in store if not str(pair[1]).startswith("=")]
    for name in _TOKEN_FIELDS:
        for prop in props:
            if prop.lower() == name:
                return prop
    for prop in props:
        if "token" in prop.lower():
            return prop
    return ""


def _auth_header(text: str, anchor: int) -> tuple[str, str]:
    bearer_at = [match.start() for match in re.finditer(r"Bearer", text)]
    best = None
    for match in _HEADER_RE.finditer(text):
        distance = min((abs(match.start() - pos) for pos in bearer_at), default=10_000)
        near_login = abs(match.start() - anchor) < 2500
        if distance > 800 and not (near_login and match.group(1) == "Authorization"):
            continue
        if best is None or distance < best[0]:
            best = (distance, match.group(1))
    if not best:
        return "", ""
    return best[1], "Bearer"


def _path_score(path: str) -> int:
    low = path.lower()
    score = 0
    if "/login" in low or low.endswith("login"):
        score += 5
    if "signin" in low or "sign-in" in low:
        score += 4
    if "session" in low:
        score += 3
    if "auth" in low:
        score += 2
    return score


def _form_action_is_empty(parsed: dict) -> bool:
    action = (parsed.get("action") or "").strip()
    if not action or action.startswith("#") or action.lower().startswith("javascript:"):
        return True
    return False


def _import_urls(script_url: str, text: str) -> list[str]:
    found = []
    for match in _IMPORT_RE.finditer(text or ""):
        absolute = _same_host_script(script_url, match.group(1))
        if absolute and absolute not in found:
            found.append(absolute)
        if len(found) >= 8:
            break
    return found


def _csrf_prefetch(window: str) -> tuple[str, str]:
    field = ""
    for match in re.finditer(r"""['"]?(csrfToken|csrf_token|_csrf)['"]?\s*:|['"](csrfToken|csrf_token|_csrf)['"]""", window or ""):
        field = match.group(1) or match.group(2)
        break
    if not field or not _named(field):
        return "", ""
    for match in re.finditer(r"""['"`](/(?:[^'"`\s?#]{1,100}))['"`]""", window or ""):
        path = match.group(1).split("?", 1)[0].split("#", 1)[0]
        if "csrf" not in path.lower() or not path.startswith("/") or ".." in path.split("/") or len(path) > 120:
            continue
        return path, field
    return "", ""


def _user_rank(name: str) -> int:
    low = (name or "").lower()
    if low == "name":
        return 1
    return _hint_rank(low, ("username", "email", "user", "mail", "account", "login")) + 3


def _hint_rank(name: str, hints: tuple[str, ...]) -> int:
    low = name.lower()
    return sum(2 if hint == low else 0 for hint in hints)


def _script_rank(url: str) -> int:
    low = url.lower()
    score = 0
    for word, points in (("login", 5), ("auth", 4), ("index", 3), ("main", 3), ("app", 2), ("bundle", 2)):
        if word in low:
            score += points
    return score


def _same_host_script(page_url: str, src: str) -> str:
    if not src or src.startswith(("data:", "blob:", "javascript:")):
        return ""
    absolute = urljoin(page_url, src)
    page = urlsplit(page_url)
    target = urlsplit(absolute)
    if target.scheme not in ("http", "https"):
        return ""
    if (target.hostname or "").lower() != (page.hostname or "").lower():
        return ""
    if (target.port or (443 if target.scheme == "https" else 80)) != (page.port or (443 if page.scheme == "https" else 80)):
        return ""
    return absolute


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
    if found.get("app_kind") == "choice":
        labels = ", ".join(item["label"] for item in found.get("choices") or [])
        return f"Mehrere Anmeldungen gefunden: {labels}. Eine auswählen und diese Anmeldung übernehmen. Danach Benutzername und Passwort eintragen und speichern."
    if found.get("app_kind") == "plex":
        return (
            f"Plex-Anmeldung erkannt: {found['where']}. "
            "FormGate meldet sich mit dem Plex-Konto bei Plex an und öffnet damit Seerr. "
            "Benutzername und Passwort sind die von Plex. "
            "Das Zusatzfeld formgate_login muss stehen bleiben."
        )
    if found.get("app_kind") == "json":
        extra = found.get("extra_fields") or {}
        session = []
        if extra.get("formgate_header"):
            session.append("Header " + extra["formgate_header"])
        if extra.get("formgate_store"):
            session.append("Speicher im Browser")
        if not session:
            session.append("Cookie der Anwendung")
        return (
            f"Skript-Anmeldung erkannt: {found['where']}. "
            f"{'Formularwerte' if (found.get('extra_fields') or {}).get('formgate_content') == 'form' else 'JSON'} an {found['login_path']}. "
            f"Benutzer-Feld {found['username_field']}, Passwort-Feld {found['password_field']}. "
            + (f"CSRF kommt von {extra['formgate_csrf_url']}. " if extra.get("formgate_csrf_url") else "")
            + "Sitzung über " + " und ".join(session) + ". "
            "Die Zusatzfelder formgate_ beim Speichern behalten. Erfolgs-Cookie bleibt leer."
        )
    if found.get("app_kind") == "authjs":
        return (
            f"Anmeldung aus der Anwendung gelesen: {found['where']}. "
            f"Schnittstelle {found['login_path']}. "
            f"Benutzer-Feld {found['username_field']}, Passwort-Feld {found['password_field']}. "
            "FormGate holt das CSRF-Cookie, das diese Anmeldung verlangt, und schickt es mit. "
            "Die Zusatzfelder formgate_ beim Speichern behalten. Erfolgs-Cookie bleibt leer."
        )
    if found.get("app_kind") == "homarr":
        provider = (found.get("extra_fields") or {}).get("formgate_provider") or "credentials"
        label = _HOMARR_METHODS.get(provider, _HOMARR_METHODS["credentials"])[0]
        return (
            f"Homarr erkannt: {found['where']}. "
            f"{label}. Die Anmeldung geht an {found['login_path']}, "
            "mit dem CSRF-Cookie, das Homarr dafür verlangt. "
            "Benutzer-Feld name, Passwort-Feld password. "
            "Die Zusatzfelder formgate_ beim Speichern behalten. Erfolgs-Cookie bleibt leer."
        )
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
