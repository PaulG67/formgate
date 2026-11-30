import ipaddress
import json
import re
from urllib.parse import urlsplit

from flask import current_app

from app.security import host_is_safe, valid_public_host, valid_upstream

FIELD_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def groups_from_text(value: str) -> list[str]:
    groups = []
    for part in (value or "").replace("\n", ",").split(","):
        item = part.strip()
        if not item:
            continue
        if len(item) > 80 or any(ch in item for ch in "\r\n\x00"):
            raise ValueError("Ein Gruppenname ist ungültig.")
        if item not in groups:
            groups.append(item)
    return groups


def cookie_domain(value: str) -> str:
    text = (value or "").strip().lower()
    if not text:
        return ""
    name = text[1:] if text.startswith(".") else text
    if not valid_public_host(name) or ":" in name:
        raise ValueError("Die Cookie-Domain ist kein Hostname.")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return "." + name
    raise ValueError("Die Cookie-Domain darf keine IP-Adresse sein.")


def session_hours(value: str) -> int:
    try:
        hours = int((value or "").strip())
    except ValueError as exc:
        raise ValueError("Die Sitzungsdauer muss eine Zahl sein.") from exc
    if not 1 <= hours <= 168:
        raise ValueError("Die Sitzungsdauer liegt zwischen 1 und 168 Stunden.")
    return hours


def _field(value: str, label: str) -> str:
    text = (value or "").strip()
    if not FIELD_NAME.match(text):
        raise ValueError(f"{label} enthält unerlaubte Zeichen.")
    return text


def clean_portal(form, store, portal_id: int | None = None) -> dict:
    name = (form.get("name") or "").strip()
    if not name or len(name) > 80 or any(ch in name for ch in "\r\n\x00"):
        raise ValueError("Der Name fehlt oder ist zu lang.")
    host = (form.get("host") or "").strip().lower()
    if not valid_public_host(host) or ":" in host:
        raise ValueError("Die Adresse muss ein Domainname sein, ohne https:// und ohne Port.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Die Auswahlseite braucht einen Domainnamen, keine IP-Adresse.")
    from app.security import normalize_host

    admin = store.get_setting("admin_host")
    if admin and normalize_host(host) == normalize_host(admin):
        raise ValueError("Die Auswahlseite darf nicht die Adresse der Verwaltung sein.")
    if store.app_by_host(host):
        raise ValueError("Diese Adresse ist schon eine Anwendung.")
    other = store.portal_by_host(host)
    if other and other["id"] != portal_id:
        raise ValueError("Diese Auswahlseite gibt es schon.")
    return {"name": name, "host": host}


def clean_app(form, store, app_id: int | None = None) -> dict:
    name = (form.get("name") or "").strip()
    if not name or len(name) > 80 or any(ch in name for ch in "\r\n\x00"):
        raise ValueError("Der Name fehlt oder ist zu lang.")
    public_host = (form.get("public_host") or "").strip().lower()
    if not valid_public_host(public_host):
        raise ValueError("Die öffentliche Adresse muss ein Hostname sein, ohne https:// und ohne Pfad.")
    admin_host = store.get_setting("admin_host")
    from app.security import normalize_host

    if admin_host and normalize_host(public_host) == normalize_host(admin_host):
        raise ValueError("Die öffentliche Adresse darf nicht die Adresse dieser Oberfläche sein.")
    upstream = (form.get("upstream") or "").strip()
    if not valid_upstream(upstream):
        raise ValueError("Die interne Adresse muss mit http:// oder https:// beginnen, ohne Benutzername im Link.")
    hostname = urlsplit(upstream).hostname or ""
    if not host_is_safe(hostname, allow_loopback=bool(current_app.config.get("ALLOW_LOOPBACK"))):
        raise ValueError("Die interne Adresse ist nicht erlaubt oder nicht auflösbar. Lokalhost und Link-Local sind gesperrt.")
    mode = form.get("mode") or ""
    if mode not in ("gate", "form"):
        raise ValueError("Wähle einen Modus.")
    credential_mode = form.get("credential_mode") or "shared"
    if credential_mode not in ("shared", "user"):
        raise ValueError("Wähle, wem die Zugangsdaten gehören.")
    if mode == "gate":
        credential_mode = "shared"
    forward_host = form.get("forward_host") or "upstream"
    if forward_host not in ("upstream", "public"):
        raise ValueError("Wähle, welchen Host-Header die Anwendung sieht.")
    login_path = (form.get("login_path") or "/login").strip() or "/login"
    parts = urlsplit(login_path)
    if parts.scheme or parts.netloc or not login_path.startswith("/") or login_path.startswith("//"):
        raise ValueError("Der Login-Pfad muss mit / beginnen.")
    if any(ch in login_path for ch in "\r\n\x00\\"):
        raise ValueError("Der Login-Pfad ist ungültig.")
    username_field = _field(form.get("username_field") or "username", "Das Benutzer-Feld")
    password_field = _field(form.get("password_field") or "password", "Das Passwort-Feld")
    csrf_raw = (form.get("csrf_field") or "").strip()
    csrf_field = _field(csrf_raw, "Das CSRF-Feld") if csrf_raw else ""
    success_raw = (form.get("success_cookie") or "").strip()
    success_cookie = _field(success_raw, "Das Erfolgs-Cookie") if success_raw else ""
    extra_raw = (form.get("extra_fields") or "").strip()
    extra = {}
    if extra_raw:
        try:
            parsed = json.loads(extra_raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Die Zusatzfelder sind kein JSON-Objekt.") from exc
        if not isinstance(parsed, dict) or len(parsed) > 20:
            raise ValueError("Die Zusatzfelder müssen ein JSON-Objekt mit höchstens 20 Einträgen sein.")
        for key, value in parsed.items():
            if not isinstance(key, str) or not FIELD_NAME.match(key):
                raise ValueError("Ein Zusatzfeld hat einen ungültigen Namen.")
            if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                raise ValueError("Zusatzfelder dürfen nur Text oder Zahlen sein.")
            extra[key] = str(value)
    other = store.app_by_host(public_host)
    if other and other["id"] != app_id:
        raise ValueError("Diese öffentliche Adresse ist schon vergeben.")
    if store.portal_by_host(public_host):
        raise ValueError("Diese Adresse ist schon eine Auswahlseite.")
    raw_portal = (form.get("portal_id") or "").strip()
    portal_id = None
    if raw_portal:
        if not raw_portal.isdigit():
            raise ValueError("Die Auswahlseite ist ungültig.")
        portal = store.portal_by_id(int(raw_portal))
        if not portal:
            raise ValueError("Die Auswahlseite gibt es nicht.")
        parent = normalize_host(portal["host"])
        if not normalize_host(public_host).endswith("." + parent):
            raise ValueError(
                f"Die öffentliche Adresse muss eine Subdomain von {portal['host']} sein, zum Beispiel dl.{portal['host']}."
            )
        portal_id = portal["id"]
    return {
        "name": name,
        "public_host": public_host,
        "upstream": upstream.rstrip("/"),
        "mode": mode,
        "enabled": form.get("enabled") == "1",
        "allowed_groups": groups_from_text(form.get("allowed_groups") or ""),
        "login_path": login_path,
        "username_field": username_field,
        "password_field": password_field,
        "csrf_field": csrf_field,
        "extra_fields": extra,
        "success_cookie": success_cookie,
        "forward_host": forward_host,
        "tls_verify": form.get("tls_verify") == "1",
        "credential_mode": credential_mode,
        "portal_id": portal_id,
        "listed": form.get("listed") == "1" and portal_id is not None,
    }
