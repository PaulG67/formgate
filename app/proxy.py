import base64
import json
import re
import threading
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from flask import Response, current_app, g, redirect, request, stream_with_context

from app.htmlform import has_password_field, hidden_inputs
from app.messages import NOTICES
from app.security import STRIP_REQUEST, STRIP_RESPONSE, client_ip, external_scheme, host_is_safe, safe_next
from app.store import parse_stamp, utcnow

JAR_TRUST_SECONDS = 300
MAX_REWRITE = 2_000_000
_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


class LoginError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _lock_for(app_id: int, subject: str) -> threading.Lock:
    key = (app_id, subject)
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[key] = lock
        return lock


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _login_path(path: str) -> str:
    clean = urlsplit(path).path or path or "/"
    return clean.rstrip("/") or "/"


def user_allowed(app_row: dict, user: dict) -> bool:
    allowed = app_row.get("allowed_groups") or []
    if not allowed:
        return True
    return bool(set(user.get("groups") or []) & set(allowed))


def credential_subject(app_row: dict, user: dict) -> str:
    if app_row.get("credential_mode") == "user":
        return user["subject"]
    return ""


def _jar_fresh(cookies: list, updated_at: str, success_cookie: str) -> bool:
    if not cookies or not updated_at:
        return False
    try:
        age = (utcnow() - parse_stamp(updated_at)).total_seconds()
    except ValueError:
        return False
    if age > JAR_TRUST_SECONDS:
        return False
    if success_cookie and not any(item.get("name") == success_cookie for item in cookies):
        return False
    return True


def _dump_cookies(client: httpx.Client) -> list:
    items = []
    for cookie in client.cookies.jar:
        items.append(
            {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "path": cookie.path or "/",
                "secure": bool(cookie.secure),
                "expires": cookie.expires,
            }
        )
    return items


def _follow_same_host(client: httpx.Client, response: httpx.Response, hostname: str) -> httpx.Response:
    current = response
    for _ in range(5):
        if current.status_code not in (301, 302, 303, 307, 308):
            return current
        location = current.headers.get("location")
        if not location:
            return current
        nxt = urljoin(str(current.url), location)
        parts = urlsplit(nxt)
        if (parts.hostname or "").lower() != hostname.lower():
            return current
        if parts.scheme not in ("http", "https"):
            return current
        current.read()
        current = client.get(nxt)
    return current


def _still_on_login(response: httpx.Response, login_path: str, body: str) -> bool:
    if response.status_code in (401, 403):
        return True
    wanted = _login_path(login_path)
    current = _login_path(urlsplit(str(response.url)).path or "/")
    if current == wanted and (response.status_code >= 400 or has_password_field(body)):
        return True
    if response.status_code in (301, 302, 303, 307, 308):
        location = response.headers.get("location", "")
        target = _login_path(urlsplit(urljoin(str(response.url), location)).path or "/")
        if target == wanted:
            return True
    return False


def _check_upstream(hostname: str):
    if not host_is_safe(hostname, allow_loopback=bool(current_app.config.get("ALLOW_LOOPBACK"))):
        raise LoginError("blocked")


def _is_navidrome(app_row: dict) -> bool:
    extra = app_row.get("extra_fields") or {}
    return isinstance(extra, dict) and extra.get("formgate_login") == "navidrome"


def _navidrome_session(cookies: list) -> dict:
    for item in cookies or []:
        if item.get("name") != "formgate-nd":
            continue
        try:
            data = json.loads(base64.b64decode(str(item.get("value") or "")))
        except (ValueError, TypeError):
            return {}
        return data if isinstance(data, dict) else {}
    return {}


def _navidrome_token(cookies: list) -> str:
    token = _navidrome_session(cookies).get("token") or ""
    if not isinstance(token, str) or not token or any(ch in token for ch in "\r\n "):
        return ""
    return token


def _navidrome_login(app_row: dict, username: str, password: str) -> list:
    upstream = app_row["upstream"].rstrip("/")
    parts = urlsplit(upstream)
    hostname = parts.hostname or ""
    _check_upstream(hostname)
    login_path = app_row.get("login_path") or "/auth/login"
    if urlsplit(login_path).scheme or urlsplit(login_path).netloc or not login_path.startswith("/"):
        raise LoginError("login-failed")
    timeout = httpx.Timeout(5.0, read=30.0, write=30.0, pool=5.0)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True))) as client:
            response = client.post(
                upstream + login_path,
                json={"username": username, "password": password},
                headers={"Accept": "application/json"},
            )
            if response.status_code in (401, 403):
                raise LoginError("json-denied")
            if response.status_code != 200:
                raise LoginError("login-failed")
            try:
                data = response.json()
            except ValueError as exc:
                raise LoginError("login-failed") from exc
            token = data.get("token") if isinstance(data, dict) else ""
            if not isinstance(token, str) or not token:
                raise LoginError("login-failed")
            payload = {
                "token": token,
                "id": str(data.get("id") or ""),
                "name": str(data.get("name") or ""),
                "username": str(data.get("username") or username),
                "isAdmin": bool(data.get("isAdmin")),
                "avatar": str(data.get("avatar") or ""),
                "subsonicSalt": str(data.get("subsonicSalt") or ""),
                "subsonicToken": str(data.get("subsonicToken") or ""),
            }
            raw = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
            return [
                {
                    "name": "formgate-nd",
                    "value": raw,
                    "domain": hostname,
                    "path": "/",
                    "secure": False,
                    "expires": None,
                }
            ]
    except LoginError:
        raise
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc


def build_session_script(app_row: dict, cookies: list) -> str:
    parts = [
        "(function(){try{",
        "if(navigator.serviceWorker){navigator.serviceWorker.getRegistrations().then(function(list){list.forEach(function(item){item.unregister()})})}",
        _session_statements(app_row or {}, cookies or []),
        "}catch(e){}})();\n",
    ]
    return "".join(parts)


def _session_statements(app_row: dict, cookies: list) -> str:
    if _is_navidrome(app_row):
        raw = ""
        for item in cookies:
            if item.get("name") == "formgate-nd":
                raw = str(item.get("value") or "")
        if not raw or not _navidrome_session(cookies).get("token"):
            return ""
        return (
            "var e=JSON.parse(atob("
            + json.dumps(raw)
            + "));if(e.token)localStorage.setItem('token',e.token);"
            "if(e.id)localStorage.setItem('userId',String(e.id));"
            "localStorage.setItem('name',e.name||'');"
            "localStorage.setItem('username',e.username||'');"
            "if(e.avatar)localStorage.setItem('avatar',e.avatar);"
            "localStorage.setItem('role',e.isAdmin?'admin':'regular');"
            "localStorage.setItem('subsonic-salt',e.subsonicSalt||'');"
            "localStorage.setItem('subsonic-token',e.subsonicToken||'');"
            "localStorage.setItem('is-authenticated','true');"
        )
    profile = _json_profile(app_row) or {}
    raw_store = str(profile.get("formgate_store") or "")
    session = _json_session(cookies)
    if not raw_store or not session:
        return ""
    try:
        mapping = json.loads(raw_store)
    except ValueError:
        return ""
    if not isinstance(mapping, list) or not mapping:
        return ""
    blob = base64.b64encode(json.dumps(session, separators=(",", ":")).encode("utf-8")).decode("ascii")
    mapped = base64.b64encode(json.dumps(mapping, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return (
        "var e=JSON.parse(atob("
        + json.dumps(blob)
        + "));var map=JSON.parse(atob("
        + json.dumps(mapped)
        + "));map.forEach(function(pair){var key=pair[0],src=pair[1];if(!key||typeof src!=='string')return;"
        "if(src.charAt(0)==='='){localStorage.setItem(key,src.slice(1));return;}"
        "var v=e[src];if(v===undefined||v===null||v==='')return;"
        "localStorage.setItem(key,typeof v==='string'?v:String(v));});"
    )


def _inject_boot(body: bytes) -> bytes:
    text = body.decode("utf-8", errors="replace")
    tag = '<script src="/_formgate/session.js"></script>'
    if tag in text:
        return body
    lowered = text.lower()
    for marker in ("<head", "<body", "<html"):
        start = lowered.find(marker)
        if start < 0:
            continue
        end = text.find(">", start)
        if end < 0:
            continue
        return (text[: end + 1] + tag + text[end + 1 :]).encode("utf-8")
    return body


def _inject_navidrome(body: bytes, cookies: list) -> bytes:
    session = _navidrome_session(cookies)
    if not session.get("token"):
        return body
    text = body.decode("utf-8", errors="replace")
    lowered = text.lower()
    if "navidrome" not in lowered or 'id="root"' not in lowered:
        return body
    raw = ""
    for item in cookies or []:
        if item.get("name") == "formgate-nd":
            raw = str(item.get("value") or "")
    script = (
        "<script>(function(){try{var e=JSON.parse(atob("
        + json.dumps(raw)
        + "));if(e.token)localStorage.setItem('token',e.token);"
        "if(e.id)localStorage.setItem('userId',String(e.id));"
        "localStorage.setItem('name',e.name||'');"
        "localStorage.setItem('username',e.username||'');"
        "if(e.avatar)localStorage.setItem('avatar',e.avatar);"
        "localStorage.setItem('role',e.isAdmin?'admin':'regular');"
        "localStorage.setItem('subsonic-salt',e.subsonicSalt||'');"
        "localStorage.setItem('subsonic-token',e.subsonicToken||'');"
        "localStorage.setItem('is-authenticated','true');"
        "}catch(err){}})();</script>"
    )
    start = lowered.find("<body")
    if start < 0:
        return body
    end = text.find(">", start)
    if end < 0:
        return body
    return (text[: end + 1] + script + text[end + 1 :]).encode("utf-8")


def _json_profile(app_row: dict) -> dict | None:
    extra = app_row.get("extra_fields") or {}
    if isinstance(extra, dict) and extra.get("formgate_login") == "json":
        return extra
    return None


def _json_session(cookies: list) -> dict:
    for item in cookies or []:
        if item.get("name") != "formgate-json":
            continue
        try:
            data = json.loads(base64.b64decode(str(item.get("value") or "")))
        except (ValueError, TypeError):
            return {}
        body = data.get("body") if isinstance(data, dict) else None
        return body if isinstance(body, dict) else {}
    return {}


def _json_token(cookies: list, preferred: str) -> str:
    body = _json_session(cookies)
    if preferred and isinstance(body.get(preferred), str) and body[preferred]:
        return body[preferred]
    for key in ("access_token", "id_token", "token", "jwt", "sessionToken", "session"):
        value = body.get(key)
        if isinstance(value, str) and value and "\n" not in value and "\r" not in value:
            return value
    return ""


def _json_login(app_row: dict, username: str, password: str) -> list:
    profile = _json_profile(app_row) or {}
    upstream = app_row["upstream"].rstrip("/")
    parts = urlsplit(upstream)
    hostname = parts.hostname or ""
    _check_upstream(hostname)
    login_path = app_row.get("login_path") or "/login"
    if urlsplit(login_path).scheme or urlsplit(login_path).netloc or not login_path.startswith("/"):
        raise LoginError("login-failed")
    user_field = app_row.get("username_field") or "username"
    pass_field = app_row.get("password_field") or "password"
    payload = {user_field: username, pass_field: password}
    raw_body = str(profile.get("formgate_body") or "")
    if raw_body:
        try:
            extra_body = json.loads(raw_body)
        except ValueError:
            extra_body = None
        if isinstance(extra_body, dict):
            for key, value in extra_body.items():
                if isinstance(key, str) and key not in payload and isinstance(value, (str, int, float)):
                    payload[key] = value
    headers = {"Accept": "application/json"}
    login_header = str(profile.get("formgate_login_header") or "")
    login_value = str(profile.get("formgate_login_value") or "")
    if _header_name(login_header) and login_value and _header_value(login_value):
        headers[login_header] = login_value
    timeout = httpx.Timeout(5.0, read=30.0, write=30.0, pool=5.0)
    posted = payload
    as_form = str(profile.get("formgate_content") or "") == "form"
    if as_form:
        posted = {key: _form_value(value) for key, value in payload.items()}
    csrf_path = str(profile.get("formgate_csrf_url") or "")
    csrf_field = str(profile.get("formgate_csrf_field") or "")
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True))) as client:
            if csrf_path:
                if (
                    not csrf_path.startswith("/")
                    or urlsplit(csrf_path).scheme
                    or urlsplit(csrf_path).netloc
                    or ".." in csrf_path.split("/")
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", csrf_field)
                ):
                    raise LoginError("login-failed")
                csrf_response = client.get(upstream + csrf_path, headers={"Accept": "application/json"})
                if csrf_response.status_code != 200:
                    raise LoginError("login-failed")
                try:
                    csrf_body = csrf_response.json()
                except ValueError:
                    csrf_body = None
                token = csrf_body.get(csrf_field) if isinstance(csrf_body, dict) else None
                if not isinstance(token, str) or not token or len(token) > 500 or any(ch in token for ch in "\r\n"):
                    raise LoginError("login-failed")
                posted[csrf_field] = token
            response = client.post(
                upstream + login_path,
                data=posted if as_form else None,
                json=None if as_form else posted,
                headers=headers,
            )
            if response.status_code in (401, 403):
                raise LoginError("json-denied")
            if response.status_code != 200:
                raise LoginError("login-failed")
            data = _login_body(response)
            cookies = _dump_cookies(client)
            token = ""
            preferred = str(profile.get("formgate_token") or "")
            if preferred and isinstance(data.get(preferred), str):
                token = data[preferred]
            elif any(isinstance(data.get(key), str) and data.get(key) for key in ("access_token", "id_token", "token", "jwt")):
                token = "present"
            if not cookies and not token and not profile.get("formgate_store"):
                raise LoginError("login-failed")
            if data:
                raw = base64.b64encode(json.dumps({"body": data}, separators=(",", ":")).encode("utf-8")).decode("ascii")
                cookies.append(
                    {
                        "name": "formgate-json",
                        "value": raw,
                        "domain": hostname,
                        "path": "/",
                        "secure": False,
                        "expires": None,
                    }
                )
            return cookies
    except LoginError:
        raise
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc


def _header_name(name: str) -> bool:
    return bool(name) and len(name) <= 48 and all(ch.isalnum() or ch == "-" for ch in name)


def _header_value(value: str) -> bool:
    return bool(value) and len(value) <= 2000 and "\r" not in value and "\n" not in value


def _form_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _plain_token(text: str) -> str:
    if not isinstance(text, str):
        return ""
    token = text.strip().strip('"')
    if not 20 <= len(token) <= 4000 or any(ch.isspace() for ch in token) or "<" in token:
        return ""
    return token


def _login_body(response) -> dict:
    try:
        loaded = response.json()
    except ValueError:
        loaded = None
    if isinstance(loaded, dict):
        return _scalar_body(loaded)
    if isinstance(loaded, str):
        token = _plain_token(loaded)
        return {"token": token} if token else {}
    token = _plain_token(response.text)
    return {"token": token} if token else {}


def _scalar_body(data: dict) -> dict:
    kept = {}
    for key, value in list(data.items())[:40]:
        name = str(key)[:64]
        if isinstance(value, str):
            kept[name] = value[:4000]
        elif isinstance(value, bool) or isinstance(value, (int, float)):
            kept[name] = value
    for nest in ("data", "result", "user"):
        inner = data.get(nest)
        if not isinstance(inner, dict):
            continue
        for key, value in list(inner.items())[:20]:
            if key in kept or not isinstance(value, (str, int, float, bool)):
                continue
            kept[str(key)[:64]] = value[:4000] if isinstance(value, str) else value
    return kept


def _inject_json(body: bytes, cookies: list, app_row: dict) -> bytes:
    profile = _json_profile(app_row) or {}
    raw_store = str(profile.get("formgate_store") or "")
    if not raw_store:
        return body
    try:
        mapping = json.loads(raw_store)
    except ValueError:
        return body
    if not isinstance(mapping, list) or not mapping:
        return body
    session = _json_session(cookies)
    if not session:
        return body
    text = body.decode("utf-8", errors="replace")
    lowered = text.lower()
    start = lowered.find("<body")
    if start < 0:
        return body
    end = text.find(">", start)
    if end < 0:
        return body
    blob = base64.b64encode(json.dumps(session, separators=(",", ":")).encode("utf-8")).decode("ascii")
    mapped = base64.b64encode(json.dumps(mapping, separators=(",", ":")).encode("utf-8")).decode("ascii")
    script = (
        "<script>(function(){try{var e=JSON.parse(atob("
        + json.dumps(blob)
        + "));var map=JSON.parse(atob("
        + json.dumps(mapped)
        + "));map.forEach(function(pair){var key=pair[0],src=pair[1];if(!key||typeof src!=='string')return;"
        "if(src.charAt(0)==='='){localStorage.setItem(key,src.slice(1));return;}"
        "var v=e[src];if(v===undefined||v===null||v==='')return;"
        "localStorage.setItem(key,typeof v==='string'?v:String(v));});}catch(err){}})();</script>"
    )
    return (text[: end + 1] + script + text[end + 1 :]).encode("utf-8")


def _with_json_auth(headers: dict, cookies: list, app_row: dict) -> dict:
    profile = _json_profile(app_row) or {}
    name = str(profile.get("formgate_header") or "")
    if not _header_name(name):
        return headers
    token = _json_token(cookies, str(profile.get("formgate_token") or ""))
    if not token or any(ch in token for ch in "\r\n"):
        return headers
    prefix = str(profile.get("formgate_prefix") or "")
    if "{token}" in prefix:
        if '"' in token or "\\" in token:
            return headers
        value = prefix.replace("{token}", token)
    elif prefix and not token.lower().startswith(prefix.lower()):
        value = prefix + " " + token
    else:
        value = token
    if not _header_value(value):
        return headers
    for key in list(headers):
        if key.lower() == name.lower():
            del headers[key]
    headers[name] = value
    return headers


def _is_plex(app_row: dict) -> bool:
    extra = app_row.get("extra_fields") or {}
    return isinstance(extra, dict) and extra.get("formgate_login") == "plex"


def _plex_auth_token(username: str, password: str) -> str:
    if not host_is_safe("plex.tv", allow_loopback=False):
        raise LoginError("blocked")
    timeout = httpx.Timeout(5.0, read=20.0, write=20.0, pool=5.0)
    headers = {
        "Accept": "application/json",
        "X-Plex-Client-Identifier": "formgate",
        "X-Plex-Product": "FormGate",
        "X-Plex-Version": "1",
        "X-Plex-Device": "FormGate",
        "X-Plex-Device-Name": "FormGate",
        "X-Plex-Platform": "FormGate",
    }
    try:
        response = httpx.post(
            "https://plex.tv/api/v2/users/signin",
            data={"login": username, "password": password, "noGuest": "true"},
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc
    text = response.text.lower()
    if response.status_code != 200:
        if "verification" in text or "two-factor" in text or "otp" in text:
            raise LoginError("plex-2fa")
        raise LoginError("json-denied")
    try:
        payload = response.json()
    except ValueError as exc:
        raise LoginError("login-failed") from exc
    user = payload.get("user") if isinstance(payload, dict) else None
    token = ""
    if isinstance(user, dict) and isinstance(user.get("authToken"), str):
        token = user["authToken"]
    elif isinstance(payload, dict) and isinstance(payload.get("authToken"), str):
        token = payload["authToken"]
    if not token or any(ch in token for ch in "\r\n"):
        raise LoginError("login-failed")
    return token


def _plex_login(app_row: dict, username: str, password: str) -> list:
    upstream = app_row["upstream"].rstrip("/")
    parts = urlsplit(upstream)
    hostname = parts.hostname or ""
    _check_upstream(hostname)
    token = _plex_auth_token(username, password)
    timeout = httpx.Timeout(5.0, read=30.0, write=30.0, pool=5.0)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True))) as client:
            response = client.post(
                upstream + "/api/v1/auth/plex",
                json={"authToken": token},
                headers={"Accept": "application/json"},
            )
            if response.status_code in (401, 403):
                raise LoginError("json-denied")
            if response.status_code != 200:
                raise LoginError("login-failed")
            cookies = _dump_cookies(client)
            if not any(item.get("name") == "connect.sid" for item in cookies):
                raise LoginError("cookie")
            return cookies
    except LoginError:
        raise
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc


def _is_homarr(app_row: dict) -> bool:
    extra = app_row.get("extra_fields") or {}
    return isinstance(extra, dict) and extra.get("formgate_login") in ("homarr", "authjs")


def _homarr_login(app_row: dict, username: str, password: str) -> list:
    extra = app_row.get("extra_fields") or {}
    provider = str(extra.get("formgate_provider") or "credentials")
    if provider not in ("credentials", "ldap"):
        raise LoginError("login-failed")
    upstream = app_row["upstream"].rstrip("/")
    parts = urlsplit(upstream)
    hostname = parts.hostname or ""
    _check_upstream(hostname)
    timeout = httpx.Timeout(5.0, read=30.0, write=30.0, pool=5.0)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True))) as client:
            csrf_response = client.get(upstream + "/api/auth/csrf", headers={"Accept": "application/json"})
            if csrf_response.status_code != 200:
                raise LoginError("login-failed")
            try:
                token = csrf_response.json().get("csrfToken")
            except ValueError:
                token = ""
            if not isinstance(token, str) or not token or len(token) > 500 or any(ch in token for ch in "\r\n&="):
                raise LoginError("login-failed")
            user_field = app_row.get("username_field") or "name"
            pass_field = app_row.get("password_field") or "password"
            response = client.post(
                upstream + "/api/auth/callback/" + provider,
                data={
                    user_field: username,
                    pass_field: password,
                    "csrfToken": token,
                    "callbackUrl": "/",
                    "json": "true",
                },
                headers={"Accept": "application/json"},
            )
            cookies = _dump_cookies(client)
            rejected = _authjs_rejected(response)
            if rejected or not _has_session_cookie(cookies):
                raise LoginError("json-denied" if rejected or response.status_code in (401, 403) else "login-failed")
            return cookies
    except LoginError:
        raise
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc


def _authjs_rejected(response) -> bool:
    target = ""
    if response.status_code in (301, 302, 303, 307, 308):
        target = response.headers.get("location") or ""
    else:
        try:
            data = response.json()
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("url"), str):
            target = data["url"]
    query = urlsplit(target).query.lower()
    return query.startswith("error=") or "&error=" in query


def _has_session_cookie(cookies: list) -> bool:
    for item in cookies:
        name = str(item.get("name") or "").lower()
        if "csrf" in name:
            continue
        if name.endswith("session-token"):
            return True
    return False


def form_login(app_row: dict, username: str, password: str) -> list:
    if _is_navidrome(app_row):
        return _navidrome_login(app_row, username, password)
    if _is_plex(app_row):
        return _plex_login(app_row, username, password)
    if _is_homarr(app_row):
        return _homarr_login(app_row, username, password)
    if _json_profile(app_row):
        return _json_login(app_row, username, password)
    upstream = app_row["upstream"].rstrip("/")
    parts = urlsplit(upstream)
    hostname = parts.hostname or ""
    _check_upstream(hostname)
    login_path = app_row.get("login_path") or "/login"
    if urlsplit(login_path).scheme or urlsplit(login_path).netloc or not login_path.startswith("/"):
        raise LoginError("login-failed")
    page_url = upstream + login_path
    timeout = httpx.Timeout(5.0, read=30.0, write=30.0, pool=5.0)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True))) as client:
            page = client.get(page_url)
            text = page.content[:MAX_REWRITE].decode("utf-8", errors="replace")
            hidden = hidden_inputs(text)
            fields = dict(hidden)
            extra = app_row.get("extra_fields") or {}
            if isinstance(extra, dict):
                for key, value in extra.items():
                    if str(key).startswith("formgate_"):
                        continue
                    fields[str(key)] = str(value)
            csrf_field = app_row.get("csrf_field") or ""
            if csrf_field and csrf_field not in hidden:
                raise LoginError("csrf")
            fields[app_row["username_field"]] = username
            fields[app_row["password_field"]] = password
            posted = client.post(page_url, data=fields)
            final = _follow_same_host(client, posted, hostname)
            body = ""
            if final.status_code == 200:
                body = final.content[:MAX_REWRITE].decode("utf-8", errors="replace")
            cookies = _dump_cookies(client)
            success_cookie = app_row.get("success_cookie") or ""
            if success_cookie:
                if not any(item["name"] == success_cookie for item in cookies):
                    raise LoginError("cookie")
            elif _still_on_login(final, login_path, body):
                raise LoginError("password-page")
            return cookies
    except LoginError:
        raise
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc


def _is_basic(app_row: dict) -> bool:
    extra = app_row.get("extra_fields") or {}
    return isinstance(extra, dict) and extra.get("formgate_login") == "basic"


def _with_basic_auth(headers: dict, app_row: dict, user: dict) -> dict:
    cred = current_app.extensions["store"].credential(app_row["id"], credential_subject(app_row, user))
    if not cred or not cred.get("username") or not cred.get("password"):
        return headers
    username = str(cred["username"])
    password = str(cred["password"])
    if any(ch in username + password for ch in "\r\n"):
        return headers
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    for key in list(headers):
        if key.lower() == "authorization":
            del headers[key]
    headers["Authorization"] = "Basic " + token
    return headers


def ensure_login(app_row: dict, user: dict, *, force: bool = False):
    if _is_basic(app_row):
        cred = current_app.extensions["store"].credential(app_row["id"], credential_subject(app_row, user))
        if not cred or not cred.get("username") or not cred.get("password"):
            raise LoginError("no-creds" if app_row.get("credential_mode") == "user" else "no-shared-creds")
        return
    store = current_app.extensions["store"]
    subject = user["subject"]
    cookies, updated = store.get_jar(app_row["id"], subject)
    if not force and _jar_fresh(cookies, updated, app_row.get("success_cookie") or ""):
        return
    cred = store.credential(app_row["id"], credential_subject(app_row, user))
    if not cred or not cred.get("username") or not cred.get("password"):
        raise LoginError("no-creds" if app_row.get("credential_mode") == "user" else "no-shared-creds")
    with _lock_for(app_row["id"], subject):
        cookies, updated = store.get_jar(app_row["id"], subject)
        if not force and _jar_fresh(cookies, updated, app_row.get("success_cookie") or ""):
            return
        fresh = form_login(app_row, cred["username"], cred["password"])
        store.set_jar(app_row["id"], subject, fresh)
        store.audit("form.login_ok", subject=subject, ip=client_ip(), app_id=app_row["id"])


def _target_url(app_row: dict) -> str:
    path = request.path or "/"
    if not path.startswith("/") or path.startswith("//"):
        path = "/"
    if request.query_string:
        path += "?" + request.query_string.decode("utf-8", errors="ignore")
    return app_row["upstream"].rstrip("/") + path


def _request_headers(app_row: dict) -> dict:
    headers = {}
    for key, value in request.headers.items():
        if key.lower() in STRIP_REQUEST:
            continue
        if "\n" in value or "\r" in value:
            continue
        headers[key] = value
    if app_row.get("forward_host") == "public":
        headers["Host"] = request.host
    else:
        headers["Host"] = urlsplit(app_row["upstream"]).netloc
    headers["X-Forwarded-Host"] = request.host
    headers["X-Forwarded-Proto"] = external_scheme()
    headers["X-Forwarded-For"] = client_ip()
    headers["X-Real-IP"] = client_ip()
    return headers


def _with_navidrome_auth(headers: dict, cookies: list) -> dict:
    token = _navidrome_token(cookies)
    if not token:
        return headers
    for key in list(headers):
        if key.lower() == "x-nd-authorization":
            del headers[key]
    headers["X-ND-Authorization"] = "Bearer " + token
    return headers


def _rewrite_location(value: str, app_row: dict) -> str:
    if not value or (value.startswith("/") and not value.startswith("//")):
        return value
    upstream = urlsplit(app_row["upstream"])
    target = urlsplit(urljoin(app_row["upstream"].rstrip("/") + "/", value))
    same_host = (target.hostname or "").lower() == (upstream.hostname or "").lower()
    same_port = (target.port or _default_port(target.scheme)) == (upstream.port or _default_port(upstream.scheme))
    if not same_host or not same_port:
        return value
    public = urlsplit(f"{external_scheme()}://{request.host}")
    return urlunsplit(target._replace(scheme=public.scheme, netloc=public.netloc))


def _response_headers(response: httpx.Response, app_row: dict, rewritten: bool, *, decoded: bool = False) -> list:
    items = []
    for key, value in response.headers.items():
        low = key.lower()
        if low in STRIP_RESPONSE:
            continue
        if (rewritten or decoded) and low in ("content-length", "content-encoding", "etag", "content-md5"):
            continue
        if "\n" in value or "\r" in value:
            continue
        if low == "location":
            value = _rewrite_location(value, app_row)
        items.append((key, value))
    return items


def _content_was_decoded(response: httpx.Response) -> bool:
    supported = {"gzip", "x-gzip", "deflate", "br", "zstd"}
    values = [part.strip().lower() for part in response.headers.get_list("content-encoding")]
    return bool(values) and all(part in supported for part in values)


def _rewrite_body(raw: bytes, response: httpx.Response, app_row: dict) -> tuple[bytes, bool]:
    ctype = response.headers.get("content-type", "").lower()
    if "text/html" not in ctype and "text/css" not in ctype:
        return raw, False
    data = raw
    upstream = app_row["upstream"].rstrip("/")
    netloc = urlsplit(upstream).netloc
    public = f"{external_scheme()}://{request.host}"
    text = data.decode("utf-8", errors="replace")
    original = text
    for origin in (f"https://{netloc}", f"http://{netloc}", upstream):
        if origin and origin != public:
            text = text.replace(origin, public)
    marker = f"//{netloc}"
    public_marker = f"//{request.host}"
    if marker and marker != public_marker:
        text = text.replace(marker, public_marker)
    if text == original and data == raw:
        return raw, False
    return text.encode("utf-8"), True


def _is_login_wall(response: httpx.Response, app_row: dict) -> bool:
    if app_row.get("mode") != "form":
        return False
    if response.status_code == 401:
        return True
    if response.status_code not in (301, 302, 303, 307, 308):
        return False
    location = response.headers.get("location", "")
    target = _login_path(urlsplit(urljoin(str(response.url), location)).path or "/")
    return target == _login_path(app_row.get("login_path") or "/login")


def _body():
    if request.method in ("GET", "HEAD"):
        return None

    def generate():
        while True:
            chunk = request.stream.read(65536)
            if not chunk:
                break
            yield chunk

    return generate()


def _close(response, client):
    try:
        response.close()
    finally:
        client.close()


def _cookie_header(items: list, hostname: str) -> str:
    host = (hostname or "").lower()
    pairs = []
    for item in items or []:
        domain = str(item.get("domain") or host).lstrip(".").lower()
        if domain and domain != host and not host.endswith("." + domain):
            continue
        name = str(item.get("name") or "")
        if name.startswith("formgate-"):
            continue
        value = str(item.get("value") or "")
        if not name or any(ch in name + value for ch in "\r\n;"):
            continue
        pairs.append(f"{name}={value}")
    return "; ".join(pairs)


def _absorb(existing: list, client: httpx.Client, hostname: str) -> list:
    merged = {(item.get("name"), item.get("path") or "/"): dict(item) for item in existing or []}
    for cookie in client.cookies.jar:
        merged[(cookie.name, cookie.path or "/")] = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain or hostname,
            "path": cookie.path or "/",
            "secure": bool(cookie.secure),
            "expires": cookie.expires,
        }
    return list(merged.values())


def _send(app_row: dict, user: dict):
    upstream = urlsplit(app_row["upstream"])
    _check_upstream(upstream.hostname or "")
    store = current_app.extensions["store"]
    cookies, _updated = store.get_jar(app_row["id"], user["subject"])
    timeout = httpx.Timeout(5.0, read=600.0, write=120.0, pool=5.0)
    client = httpx.Client(timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True)))
    headers = _request_headers(app_row)
    if _is_basic(app_row) or getattr(g, "device_auth", False):
        for key in list(headers):
            if key.lower() == "authorization":
                del headers[key]
    if _is_basic(app_row):
        headers = _with_basic_auth(headers, app_row, user)
    if _is_navidrome(app_row):
        headers = _with_navidrome_auth(headers, cookies)
    elif _json_profile(app_row):
        headers = _with_json_auth(headers, cookies, app_row)
    cookie_header = _cookie_header(cookies, upstream.hostname or "")
    if cookie_header:
        headers["Cookie"] = cookie_header
    try:
        outgoing = client.build_request(
            request.method,
            _target_url(app_row),
            headers=headers,
            content=_body(),
        )
        upstream_response = client.send(outgoing, stream=True)
    except Exception:
        client.close()
        raise
    return client, upstream_response, cookies


def _finish(app_row: dict, user: dict, client, upstream_response, previous: list, *, save_jar: bool):
    if save_jar:
        hostname = urlsplit(app_row["upstream"]).hostname or ""
        current_app.extensions["store"].set_jar(
            app_row["id"], user["subject"], _absorb(previous, client, hostname)
        )
    status = upstream_response.status_code
    if status in (204, 304) or request.method == "HEAD":
        headers = _response_headers(upstream_response, app_row, False)
        _close(upstream_response, client)
        g.proxied = True
        return Response(b"", status=status, headers=headers)
    ctype = upstream_response.headers.get("content-type", "").lower()
    rewriteable = "text/html" in ctype or "text/css" in ctype
    length = upstream_response.headers.get("content-length")
    too_big = length is not None and length.isdigit() and int(length) > MAX_REWRITE
    decoded = _content_was_decoded(upstream_response)
    if rewriteable and not too_big:
        raw = upstream_response.read()
        if len(raw) <= MAX_REWRITE:
            body, rewritten = _rewrite_body(raw, upstream_response, app_row)
            if _is_navidrome(app_row):
                injected = _inject_navidrome(body, previous)
                if injected != body:
                    body = injected
                    rewritten = True
            elif _json_profile(app_row):
                injected = _inject_json(body, previous, app_row)
                if injected != body:
                    body = injected
                    rewritten = True
            if "text/html" in ctype:
                booted = _inject_boot(body)
                if booted != body:
                    body = booted
                    rewritten = True
            headers = _response_headers(upstream_response, app_row, rewritten, decoded=decoded)
            _close(upstream_response, client)
            g.proxied = True
            return Response(body, status=status, headers=headers)
        headers = _response_headers(upstream_response, app_row, False, decoded=True)
        _close(upstream_response, client)
        g.proxied = True
        return Response(raw, status=status, headers=headers)
    headers = _response_headers(upstream_response, app_row, False)

    def generate():
        try:
            for chunk in upstream_response.iter_raw():
                yield chunk
        finally:
            _close(upstream_response, client)

    g.proxied = True
    return Response(stream_with_context(generate()), status=status, headers=headers)


def forward(app_row: dict, user: dict, *, retried: bool = False):
    try:
        client, upstream_response, previous = _send(app_row, user)
    except LoginError as exc:
        return _failure(app_row, user, exc.code)
    except httpx.HTTPError:
        if app_row.get("mode") == "form":
            return _failure(app_row, user, "network")
        return _page("Nicht erreichbar", NOTICES["network"], 502)
    if _is_login_wall(upstream_response, app_row) and not retried:
        _close(upstream_response, client)
        try:
            ensure_login(app_row, user, force=True)
        except LoginError as exc:
            return _failure(app_row, user, exc.code)
        if request.method not in ("GET", "HEAD"):
            return _page(
                "Anmeldung erneuert",
                "Die Sitzung der Anwendung war abgelaufen und wurde neu aufgebaut. Bitte sende das Formular noch einmal.",
                409,
            )
        return forward(app_row, user, retried=True)
    try:
        return _finish(app_row, user, client, upstream_response, previous, save_jar=True)
    except Exception:
        _close(upstream_response, client)
        raise


def _failure(app_row: dict, user: dict, code: str):
    current_app.extensions["store"].audit(
        "form.login_failed",
        subject=user.get("subject", ""),
        ip=client_ip(),
        app_id=app_row["id"],
        detail=code,
    )
    return _page("Anmeldung fehlgeschlagen", NOTICES.get(code, NOTICES["login-failed"]), 502)


def _page(title: str, text: str, status: int):
    from flask import render_template

    body = render_template("simple.html", title=title, text=text)
    return Response(body, status=status, content_type="text/html; charset=utf-8")


_WEBDAV_METHODS = {"PROPFIND", "REPORT", "MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH"}
_PASSWORD_AGENTS = ("dataaccessd", "cfnetwork", "calendaragent", "dav/", "davx", "radicale", "carddav", "caldav")


def _basic_pair() -> tuple[str, str] | None:
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header.split(" ", 1)[1].strip(), validate=True)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeError):
        return ("", "")
    if ":" not in text:
        return ("", "")
    username, password = text.split(":", 1)
    if len(username) > 200 or len(password) > 200:
        return ("", "")
    return username, password


def _password_client() -> bool:
    if request.method.upper() in _WEBDAV_METHODS:
        return True
    path = (request.path or "/").lower()
    if path.startswith("/.well-known/caldav") or path.startswith("/.well-known/carddav"):
        return True
    agent = (request.headers.get("User-Agent") or "").lower()
    if any(word in agent for word in _PASSWORD_AGENTS):
        return True
    dest = (request.headers.get("Sec-Fetch-Dest") or "").lower()
    return not dest


def _html_password_page() -> bool:
    if request.method not in ("GET", "HEAD"):
        return False
    if request.method.upper() in _WEBDAV_METHODS:
        return False
    agent = (request.headers.get("User-Agent") or "").lower()
    if any(word in agent for word in _PASSWORD_AGENTS):
        return False
    accept = (request.headers.get("Accept") or "").lower()
    return "text/html" in accept or accept in ("", "*/*")


def _basic_challenge():
    response = Response(status=401)
    response.headers["WWW-Authenticate"] = 'Basic realm="FormGate", charset="UTF-8"'
    response.headers["Cache-Control"] = "no-store"
    return response


def _device_pace() -> bool:
    limiter = current_app.extensions["limiter"]
    ip = client_ip() or "unknown"
    return limiter.allow(f"device:{ip}", 30, 600)


def _user_from_basic(app_row: dict) -> dict | None:
    parsed = _basic_pair()
    if parsed is None:
        return None
    username, password = parsed
    if not username or not password:
        return None
    return current_app.extensions["store"].authenticate_app_password(app_row["id"], username, password)


def _next_path() -> str:
    nxt = request.path or "/"
    if request.query_string:
        nxt += "?" + request.query_string.decode("utf-8", errors="ignore")
    return safe_next(nxt)


def handle_proxy(app_row: dict):
    if request.path in ("/ngsw-worker.js", "/ngsw.json"):
        g.proxied = True
        return Response(status=404)
    user = g.user
    store = current_app.extensions["store"]
    if not user:
        offered = _basic_pair()
        if offered is not None:
            user = _user_from_basic(app_row)
            if not user:
                if not _device_pace():
                    return _page("Zu viele Versuche", "Bitte warte einen Moment und versuche es erneut.", 429)
                store.audit("device.denied", ip=client_ip(), app_id=app_row["id"])
                return _basic_challenge()
            g.user = user
            g.device_auth = True
        else:
            dest = (request.headers.get("Sec-Fetch-Dest") or "").lower()
            if dest and dest != "document":
                return Response(status=401)
            from urllib.parse import quote

            nxt = quote(_next_path(), safe="/:?&=")
            if _password_client():
                if _html_password_page():
                    return redirect("/_formgate/app-login?next=" + nxt)
                return _basic_challenge()
            return redirect("/_formgate/login?next=" + nxt)
    if not user_allowed(app_row, user):
        store.audit("access.denied", subject=user["subject"], ip=client_ip(), app_id=app_row["id"])
        return _page("Kein Zugriff", "Deine Gruppen in Pocket ID dürfen diese Anwendung nicht öffnen.", 403)
    if app_row.get("mode") == "form":
        try:
            ensure_login(app_row, user)
        except LoginError as exc:
            return _failure(app_row, user, exc.code)
    return forward(app_row, user)


def probe_upstream(app_row: dict) -> None:
    parts = urlsplit(app_row["upstream"])
    _check_upstream(parts.hostname or "")
    timeout = httpx.Timeout(5.0, read=15.0, write=10.0, pool=5.0)
    try:
        httpx.get(app_row["upstream"].rstrip("/") + "/", timeout=timeout, follow_redirects=False, verify=bool(app_row.get("tls_verify", True)))
    except httpx.HTTPError as exc:
        raise LoginError("network") from exc
