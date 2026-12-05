import json

_MEDIA = 'MediaBrowser Client="FormGate", Device="FormGate", DeviceId="formgate", Version="1.0.0"'


def _row(preset_id, label, group, hint, path, user, password, cookie="", extra=None):
    return {
        "id": preset_id,
        "label": label,
        "group": group,
        "hint": hint,
        "login_path": path,
        "username_field": user,
        "password_field": password,
        "csrf_field": "",
        "success_cookie": cookie,
        "extra_fields": extra or {},
    }


def _form(preset_id, label, group, hint, path, user="username", password="password", cookie=""):
    return _row(preset_id, label, group, hint, path, user, password, cookie)


def _json(
    preset_id,
    label,
    group,
    hint,
    path,
    user="username",
    password="password",
    cookie="",
    token="",
    header="",
    prefix="",
    store="",
    content="",
    login_header="",
    login_value="",
    body="",
):
    fields = {"formgate_login": "json"}
    for key, value in (
        ("formgate_token", token),
        ("formgate_header", header),
        ("formgate_prefix", prefix),
        ("formgate_store", store),
        ("formgate_content", content),
        ("formgate_login_header", login_header),
        ("formgate_login_value", login_value),
        ("formgate_body", body),
    ):
        if value:
            fields[key] = value
    return _row(preset_id, label, group, hint, path, user, password, cookie, fields)


def _media_server(preset_id, label):
    return _json(
        preset_id,
        label,
        "Medien",
        f"Benutzername und Passwort von {label}.",
        "/Users/AuthenticateByName",
        "Username",
        "Pw",
        token="AccessToken",
        header="Authorization",
        prefix=_MEDIA + ', Token="{token}"',
        login_header="X-Emby-Authorization",
        login_value=_MEDIA,
    )


LOGIN_PRESETS = [
    _row(
        "navidrome",
        "Navidrome",
        "Medien",
        "Benutzername und Passwort von Navidrome.",
        "/auth/login",
        "username",
        "password",
        extra={"formgate_login": "navidrome"},
    ),
    _media_server("jellyfin", "Jellyfin"),
    _media_server("emby", "Emby"),
    _row(
        "seerr-plex",
        "Seerr, Overseerr oder Jellyseerr mit Plex",
        "Medien",
        "Benutzername und Passwort sind die von Plex. FormGate öffnet damit Seerr.",
        "/api/v1/auth/plex",
        "username",
        "password",
        "connect.sid",
        {"formgate_login": "plex"},
    ),
    _json(
        "seerr-local",
        "Seerr, Overseerr oder Jellyseerr lokal",
        "Medien",
        "E-Mail und Passwort des lokalen Seerr-Kontos.",
        "/api/v1/auth/local",
        "email",
        "password",
        "connect.sid",
    ),
    _json(
        "seerr-jellyfin",
        "Seerr, Overseerr oder Jellyseerr mit Jellyfin",
        "Medien",
        "Benutzername und Passwort von Jellyfin. Seerr muss Jellyfin schon kennen.",
        "/api/v1/auth/jellyfin",
        "username",
        "password",
        "connect.sid",
    ),
    _json(
        "seerr-emby",
        "Seerr, Overseerr oder Jellyseerr mit Emby",
        "Medien",
        "Benutzername und Passwort von Emby. Seerr muss Emby schon kennen.",
        "/api/v1/auth/jellyfin",
        "username",
        "password",
        "connect.sid",
    ),
    _json(
        "audiobookshelf",
        "Audiobookshelf",
        "Medien",
        "Benutzername und Passwort von Audiobookshelf.",
        "/login",
        token="token",
        header="Authorization",
        prefix="Bearer",
        store='[["token","token"]]',
    ),
    _json(
        "kavita",
        "Kavita",
        "Medien",
        "Benutzername und Passwort von Kavita.",
        "/api/Account/login",
        token="token",
        header="Authorization",
        prefix="Bearer",
        store='[["token","token"]]',
    ),
    _form("komga", "Komga", "Medien", "Benutzername und Passwort von Komga.", "/login"),
    _form("tautulli", "Tautulli", "Medien", "Benutzername und Passwort von Tautulli.", "/auth/signin"),
    _json(
        "ombi",
        "Ombi",
        "Medien",
        "Benutzername und Passwort von Ombi.",
        "/api/v1/Identity/login",
        body='{"rememberMe": true}',
    ),
    _form("sonarr", "Sonarr", "Downloads", "Benutzername und Passwort von Sonarr.", "/login"),
    _form("radarr", "Radarr", "Downloads", "Benutzername und Passwort von Radarr.", "/login"),
    _form("lidarr", "Lidarr", "Downloads", "Benutzername und Passwort von Lidarr.", "/login"),
    _form("readarr", "Readarr", "Downloads", "Benutzername und Passwort von Readarr.", "/login"),
    _form("whisparr", "Whisparr", "Downloads", "Benutzername und Passwort von Whisparr.", "/login"),
    _form("prowlarr", "Prowlarr", "Downloads", "Benutzername und Passwort von Prowlarr.", "/login"),
    _form("bazarr", "Bazarr", "Downloads", "Benutzername und Passwort von Bazarr.", "/login"),
    _json(
        "qbittorrent",
        "qBittorrent",
        "Downloads",
        "Benutzername und Passwort von qBittorrent.",
        "/api/v2/auth/login",
        cookie="SID",
        content="form",
    ),
    _form("nextcloud", "Nextcloud", "Dateien", "Benutzername und Passwort von Nextcloud.", "/login", "user", "password"),
    _form("owncloud", "ownCloud", "Dateien", "Benutzername und Passwort von ownCloud.", "/login", "user", "password"),
    _json(
        "seafile",
        "Seafile",
        "Dateien",
        "Benutzername und Passwort von Seafile.",
        "/api2/auth-token/",
        token="token",
        header="Authorization",
        prefix="Token",
        content="form",
    ),
    _json(
        "filebrowser",
        "File Browser",
        "Dateien",
        "Benutzername und Passwort von File Browser.",
        "/api/login",
        token="token",
        header="X-Auth",
        store='[["jwt","token"]]',
    ),
    _json(
        "immich",
        "Immich",
        "Dateien",
        "E-Mail und Passwort von Immich.",
        "/api/auth/login",
        "email",
        "password",
        token="accessToken",
        header="Authorization",
        prefix="Bearer",
    ),
    _form("gitea", "Gitea", "Code", "Benutzername und Passwort von Gitea.", "/user/login", "user_name", "password"),
    _form("forgejo", "Forgejo", "Code", "Benutzername und Passwort von Forgejo.", "/user/login", "user_name", "password"),
    _form("gogs", "Gogs", "Code", "Benutzername und Passwort von Gogs.", "/user/login", "user_name", "password"),
    _json(
        "portainer",
        "Portainer",
        "Code",
        "Benutzername und Passwort von Portainer.",
        "/api/auth",
        "Username",
        "Password",
        token="jwt",
        header="Authorization",
        prefix="Bearer",
    ),
    _json(
        "grafana",
        "Grafana",
        "Betrieb",
        "Benutzername und Passwort von Grafana.",
        "/login",
        "user",
        "password",
        "grafana_session",
    ),
    _json(
        "nginx-proxy-manager",
        "Nginx Proxy Manager",
        "Betrieb",
        "E-Mail und Passwort von Nginx Proxy Manager.",
        "/api/tokens",
        "identity",
        "secret",
        token="token",
        header="Authorization",
        prefix="Bearer",
        store='[["token","token"]]',
    ),
    _json(
        "adguard-home",
        "AdGuard Home",
        "Betrieb",
        "Benutzername und Passwort von AdGuard Home.",
        "/control/login",
        "name",
        "password",
    ),
    _json(
        "pocketbase",
        "PocketBase",
        "Betrieb",
        "E-Mail und Passwort von PocketBase.",
        "/api/collections/users/auth-with-password",
        "identity",
        "password",
        token="token",
        header="Authorization",
        prefix="Bearer",
    ),
    _form("paperless", "Paperless-ngx", "Bibliothek", "Benutzername und Passwort von Paperless-ngx.", "/accounts/login/"),
    _form("calibre-web", "Calibre-Web", "Bibliothek", "Benutzername und Passwort von Calibre-Web.", "/login"),
    _form("bookstack", "BookStack", "Bibliothek", "E-Mail und Passwort von BookStack.", "/login", "email", "password"),
    _form("linkding", "Linkding", "Bibliothek", "Benutzername und Passwort von Linkding.", "/login/"),
    _form("wallabag", "Wallabag", "Bibliothek", "Benutzername und Passwort von Wallabag.", "/login", "_username", "_password"),
    _json(
        "mealie",
        "Mealie",
        "Haus",
        "Benutzername oder E-Mail und Passwort von Mealie.",
        "/api/auth/token",
        token="access_token",
        header="Authorization",
        prefix="Bearer",
        content="form",
    ),
    _form("grocy", "Grocy", "Haus", "Benutzername und Passwort von Grocy.", "/login"),
    _form("firefly", "Firefly III", "Haus", "E-Mail und Passwort von Firefly III.", "/login", "email", "password"),
    _json(
        "lemmy",
        "Lemmy",
        "Haus",
        "Benutzername oder E-Mail und Passwort von Lemmy.",
        "/api/v3/user/login",
        "username_or_email",
        "password",
        token="jwt",
        header="Authorization",
        prefix="Bearer",
        store='[["jwt","jwt"]]',
    ),
]


def preset_by_id(value: str):
    key = (value or "").strip()
    if not key:
        return None
    for item in LOGIN_PRESETS:
        if item["id"] == key:
            return item
    return None


def preset_form(preset: dict) -> dict:
    extra = dict(preset["extra_fields"])
    extra["formgate_preset"] = preset["id"]
    return {
        "mode": "form",
        "login_path": preset["login_path"],
        "username_field": preset["username_field"],
        "password_field": preset["password_field"],
        "csrf_field": preset["csrf_field"],
        "success_cookie": preset["success_cookie"],
        "extra_fields": json.dumps(extra, ensure_ascii=False, separators=(",", ":")),
    }
