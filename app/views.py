import hmac
import json
import queue
import secrets
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

from flask import Response, abort, current_app, g, redirect, render_template, request, stream_with_context, url_for
from markupsafe import escape

from app.formdetect import DetectError, detect_login_form
from app.logins import LOGIN_PRESETS, preset_by_id, preset_form
from app.unraid import UnraidError, scan_templates, templates_dir
from app.forms import clean_app, cookie_domain, groups_from_text, session_hours
from app.messages import AUDIT_LABELS, NOTICES
from app.oidc import (
    OidcError,
    authorization_url,
    decode_id_token,
    discover,
    display_name,
    exchange_code,
    fetch_jwks,
    fetch_userinfo,
    groups_from,
    new_pkce,
)
from app.proxy import LoginError, build_session_script, credential_subject, ensure_login, probe_upstream, user_allowed
from app.security import SESSION_COOKIE, TXN_COOKIE, client_ip, cookie_secure, external_scheme, normalize_host, safe_next, same_host, valid_public_host
from app.store import token_matches


def register(app):
    @app.before_request
    def oidc_return_on_any_path():
        if request.method != "GET" or request.path == "/_formgate/callback":
            return None
        if request.args.get("code") and request.args.get("state"):
            return callback()
        return None

    app.add_url_rule("/health", "health", health)
    app.add_url_rule("/setup", "setup", setup, methods=["GET", "POST"])
    app.add_url_rule("/", "home", home)
    app.add_url_rule("/apps/new", "new_app", new_app, methods=["GET", "POST"])
    app.add_url_rule("/apps/detect", "detect_fields", detect_fields, methods=["POST"])
    app.add_url_rule("/apps/preset", "apply_preset", apply_preset, methods=["POST"])
    app.add_url_rule("/apps/<int:app_id>", "edit_app", edit_app, methods=["GET", "POST"])
    app.add_url_rule("/apps/<int:app_id>/test", "test_app", test_app, methods=["POST"])
    app.add_url_rule("/apps/<int:app_id>/delete", "delete_app", delete_app, methods=["GET", "POST"])
    app.add_url_rule("/apps/<int:app_id>/credentials", "credentials", credentials, methods=["GET", "POST"])
    app.add_url_rule("/apps/<int:app_id>/devices", "devices", devices, methods=["GET", "POST"])
    app.add_url_rule("/help", "help", help_page)
    app.add_url_rule("/settings", "settings", settings, methods=["GET", "POST"])
    app.add_url_rule("/settings/unraid", "scan_unraid", scan_unraid, methods=["POST"])

    @app.context_processor
    def known_logins():
        return {"login_presets": LOGIN_PRESETS, "unraid_preset_ids": _unraid_ids()}
    app.add_url_rule("/audit", "audit", audit)
    app.add_url_rule("/sessions", "sessions", sessions)
    app.add_url_rule("/sessions/<session_id>/revoke", "revoke_session", revoke_session, methods=["POST"])
    app.add_url_rule("/_formgate/session.js", "app_session_script", app_session_script)
    app.add_url_rule("/_formgate/app-login", "app_login", app_login, methods=["GET", "POST"])
    app.add_url_rule("/_formgate/login", "login", login)
    app.add_url_rule("/_formgate/callback", "callback", callback)
    app.add_url_rule("/_formgate/logout", "logout", logout, methods=["POST"])

    @app.errorhandler(403)
    def forbidden(error):
        text = error.description or "Du darfst diese Seite nicht öffnen."
        if text == "Forbidden":
            text = "Du darfst diese Seite nicht öffnen."
        return render_template("simple.html", title="Kein Zugriff", text=text), 403

    @app.context_processor
    def notices():
        code = request.args.get("m", "")
        return {"notice": NOTICES.get(code, ""), "audit_labels": AUDIT_LABELS}


def store():
    return current_app.extensions["store"]


def is_admin(user, data) -> bool:
    if user["subject"] in data.admin_subjects():
        return True
    return bool(set(user.get("groups") or []) & set(data.admin_groups()))


def health():
    return {"status": "ok"}


def setup():
    data = store()
    if data.oidc_ready():
        return redirect("/_formgate/login?next=/")
    if request.method == "GET":
        return render_template(
            "setup.html",
            source=data.get_setting("setup_source"),
            admin_host=request.host,
            error="",
        )
    if not _paced("setup", 8, 600):
        return _too_many()
    if not token_matches(request.form.get("setup_token", "").strip(), data.get_setting("setup_hash")):
        return render_template(
            "setup.html",
            source=data.get_setting("setup_source"),
            admin_host=request.form.get("admin_host") or request.host,
            error="Das Setup-Token ist falsch.",
        ), 401
    try:
        saved = _save_oidc(data, require_secret=True)
    except (OidcError, ValueError) as exc:
        return render_template(
            "setup.html",
            source=data.get_setting("setup_source"),
            admin_host=request.form.get("admin_host") or request.host,
            error=str(exc),
        ), 400
    data.audit("setup.saved", ip=client_ip())
    _remove_setup_file()
    if same_host(request.host, saved["admin_host"]):
        return redirect("/_formgate/login?next=/")
    return render_template("setup_done.html", admin_host=saved["admin_host"], scheme=external_scheme(), here=request.host)


def home():
    data = store()
    if not data.oidc_ready():
        return redirect("/setup")
    denied = _need_user()
    if denied:
        return denied
    apps = []
    for item in data.list_apps():
        if not is_admin(g.user, data) and (not item["enabled"] or not user_allowed(item, g.user)):
            continue
        if is_admin(g.user, data) or user_allowed(item, g.user):
            item = dict(item)
            subject = credential_subject(item, g.user)
            item["credential_ready"] = data.has_credential(item["id"], subject) if item["mode"] == "form" else False
            item["can_open"] = item["enabled"] and user_allowed(item, g.user)
            apps.append(item)
    return render_template("dashboard.html", apps=apps, scheme=external_scheme())


def detect_fields():
    denied = _need_admin()
    if denied:
        return denied
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("detect", 10, 600):
        return _too_many()
    draft = _draft()
    raw_id = (request.form.get("app_id") or "").strip()
    if raw_id.isdigit():
        draft["id"] = int(raw_id)
    if request.form.get("mode") != "form":
        return render_template(
            "app_form.html",
            app=draft,
            error="Felder erkennen gilt nur für Formular-Login.",
            callbacks=_callbacks(),
        ), 400
    public_host = request.form.get("public_host", "")
    upstream = request.form.get("upstream", "")
    login_path = request.form.get("login_path", "")
    login_choice = (request.form.get("login_choice") or "").strip()
    allow_loopback = bool(current_app.config.get("ALLOW_LOOPBACK"))
    events = queue.Queue()
    logger = current_app.logger

    def progress(message: str) -> None:
        events.put(str(message))

    def work() -> None:
        try:
            found = detect_login_form(
                public_host,
                upstream,
                login_path,
                allow_loopback=allow_loopback,
                progress=progress,
                choice=login_choice,
            )
            events.put(None)
            events.put(("ok", found))
        except DetectError as exc:
            events.put(None)
            events.put(("err", str(exc)))
        except Exception:
            logger.exception("Felder erkennen")
            events.put(None)
            events.put(("err", "Die Erkennung wurde abgebrochen."))

    threading.Thread(target=work, daemon=True).start()

    @stream_with_context
    def generate():
        yield render_template("detect_open.html")
        while True:
            item = events.get()
            if item is None:
                break
            yield "<li>" + str(escape(item)) + "</li>\n"
        kind, payload = events.get()
        if kind == "ok" and payload.get("app_kind") == "choice":
            yield '<li class="ok">Abgeschlossen. Mehrere Anmeldungen gefunden.</li></ol>\n'
            yield render_template(
                "app_form_body.html",
                app=draft,
                error="",
                callbacks=_callbacks(),
                detected=payload["summary"],
                choices=payload.get("choices") or [],
            )
        elif kind == "ok":
            for key in ("login_path", "username_field", "password_field", "csrf_field", "extra_fields", "extra_raw", "forward_host"):
                draft[key] = payload[key]
            if payload["tls_checked"]:
                draft["tls_verify"] = payload["tls_verify"]
            if payload.get("success_cookie"):
                draft["success_cookie"] = payload["success_cookie"]
            elif payload.get("app_kind") in ("navidrome", "json", "homarr", "authjs"):
                draft["success_cookie"] = ""
            store().audit("form.detected", subject=g.user["subject"], ip=client_ip(), detail=draft.get("public_host", ""))
            yield '<li class="ok">Abgeschlossen. Login erkannt.</li></ol>\n'
            yield render_template("app_form_body.html", app=draft, error="", callbacks=_callbacks(), detected=payload["summary"])
        else:
            yield '<li class="bad">Abgeschlossen. Kein Login erkannt.</li></ol>\n'
            yield render_template("app_form_body.html", app=draft, error=payload, callbacks=_callbacks())
        yield "</main></body></html>"

    response = Response(generate(), mimetype="text/html; charset=utf-8")
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["Cache-Control"] = "no-cache"
    return response


def new_app():
    denied = _need_admin()
    if denied:
        return denied
    if request.method == "GET":
        return render_template("app_form.html", app=None, error="", callbacks=_callbacks())
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("admin", 30, 600):
        return _too_many()
    try:
        fields = clean_app(_incoming_form(), store())
        app_id = store().save_app(fields)
        _save_shared_secret(app_id, fields, creating=True)
    except ValueError as exc:
        return render_template("app_form.html", app=_display_draft(), error=str(exc), callbacks=_callbacks()), 400
    store().audit("app.created", subject=g.user["subject"], ip=client_ip(), app_id=app_id, detail=fields["public_host"])
    return redirect(url_for("edit_app", app_id=app_id, m="saved"))


def edit_app(app_id: int):
    denied = _need_admin()
    if denied:
        return denied
    item = _own_app(app_id)
    if request.method == "GET":
        username = ""
        if item["mode"] == "form":
            subject = g.user["subject"] if item["credential_mode"] == "user" else ""
            cred = store().credential(app_id, subject)
            username = cred["username"] if cred else ""
        return render_template(
            "app_form.html",
            app=item,
            username=username,
            error="",
            callbacks=_callbacks(),
        )
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("admin", 30, 600):
        return _too_many()
    try:
        fields = clean_app(_incoming_form(), store(), app_id)
        store().save_app(fields, app_id)
        _save_shared_secret(app_id, fields, creating=False)
    except ValueError as exc:
        draft = _display_draft()
        draft["id"] = app_id
        return render_template("app_form.html", app=draft, error=str(exc), callbacks=_callbacks()), 400
    store().audit("app.updated", subject=g.user["subject"], ip=client_ip(), app_id=app_id)
    return redirect(url_for("edit_app", app_id=app_id, m="saved"))


def test_app(app_id: int):
    denied = _need_admin()
    if denied:
        return denied
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("test", 10, 600):
        return _too_many()
    item = _own_app(app_id)
    try:
        if item["mode"] == "gate":
            probe_upstream(item)
            code = "upstream-ok"
        else:
            ensure_login(item, g.user, force=True)
            code = "login-ok"
    except LoginError as exc:
        store().audit("form.login_failed", subject=g.user["subject"], ip=client_ip(), app_id=app_id, detail=exc.code)
        code = exc.code if exc.code in NOTICES else "login-failed"
    return redirect(url_for("edit_app", app_id=app_id, m=code))


def delete_app(app_id: int):
    denied = _need_admin()
    if denied:
        return denied
    item = _own_app(app_id)
    if request.method == "GET":
        return render_template("delete.html", app=item, error="")
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if request.form.get("confirm_name", "").strip() != item["name"]:
        return render_template("delete.html", app=item, error="Der Name stimmt nicht überein."), 400
    store().delete_app(app_id)
    store().audit("app.deleted", subject=g.user["subject"], ip=client_ip(), detail=item["public_host"])
    return redirect(url_for("home", m="deleted"))


def _device_login_name(user: dict) -> str:
    name = (user.get("username") or "").strip()
    if name:
        return name[:120]
    email = (user.get("email") or "").strip()
    if email:
        return email[:200]
    return user["subject"][:80]


def devices(app_id: int):
    denied = _need_user()
    if denied:
        return denied
    item = _own_app(app_id)
    if not item["enabled"] or not (is_admin(g.user, store()) or user_allowed(item, g.user)):
        abort(404)
    data = store()
    secret = ""
    error = ""
    if request.method == "POST":
        if not _csrf():
            abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
        if not _paced("device-manage", 20, 600):
            return _too_many()
        if request.form.get("revoke"):
            raw_id = request.form.get("revoke") or ""
            if not raw_id.isdigit():
                abort(400)
            removed = data.delete_app_password(app_id, int(raw_id), g.user["subject"])
            if removed:
                data.audit("device.revoked", subject=g.user["subject"], ip=client_ip(), app_id=app_id)
            return redirect(url_for("devices", app_id=app_id, m="device-revoked"))
        label = (request.form.get("label") or "").strip()
        if not label or len(label) > 40 or any(ch in label for ch in "\r\n\x00"):
            error = "Die Bezeichnung fehlt oder ist zu lang."
        else:
            try:
                secret = data.create_app_password(
                    app_id=app_id,
                    subject=g.user["subject"],
                    username=_device_login_name(g.user),
                    email=g.user.get("email") or "",
                    display_name=g.user.get("display_name") or "",
                    groups=g.user.get("groups") or [],
                    label=label,
                )
            except ValueError as exc:
                error = str(exc)
            else:
                data.audit("device.created", subject=g.user["subject"], ip=client_ip(), app_id=app_id, detail=label)
    return render_template(
        "devices.html",
        app=item,
        passwords=data.list_app_passwords(app_id, g.user["subject"]),
        login_name=_device_login_name(g.user),
        secret=secret,
        error=error,
    )


def credentials(app_id: int):
    denied = _need_user()
    if denied:
        return denied
    item = _own_app(app_id)
    if item["credential_mode"] != "user" or item["mode"] != "form" or not user_allowed(item, g.user):
        abort(404)
    cred = store().credential(app_id, g.user["subject"])
    if request.method == "GET":
        return render_template("credentials.html", app=item, username=cred["username"] if cred else "", error="")
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("creds", 20, 600):
        return _too_many()
    try:
        _write_user_secret(app_id, cred)
    except ValueError as exc:
        return render_template(
            "credentials.html",
            app=item,
            username=request.form.get("username", ""),
            error=str(exc),
        ), 400
    store().audit("credential.updated", subject=g.user["subject"], ip=client_ip(), app_id=app_id)
    return redirect(url_for("credentials", app_id=app_id, m="creds"))


def help_page():
    denied = _need_admin()
    if denied:
        return denied
    return render_template("help.html", callbacks=_callbacks(), gate=request.host)


def settings():
    denied = _need_admin()
    if denied:
        return denied
    data = store()
    if request.method == "GET":
        return render_template("settings.html", error="", callbacks=_callbacks(), values=_settings_values(data), unraid=_unraid_view())
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("admin", 20, 600):
        return _too_many()
    try:
        _save_oidc(data, require_secret=not bool(data.client_secret()))
    except (OidcError, ValueError) as exc:
        values = _settings_values(data)
        values.update(
            {
                "issuer": request.form.get("issuer", ""),
                "client_id": request.form.get("client_id", ""),
                "admin_host": request.form.get("admin_host", ""),
                "cookie_domain": request.form.get("cookie_domain", ""),
                "session_hours": request.form.get("session_hours", ""),
                "admin_groups": request.form.get("admin_groups", ""),
            }
        )
        return render_template("settings.html", error=str(exc), callbacks=_callbacks(), values=values, unraid=_unraid_view()), 400
    current_app.extensions["discovery"].clear()
    data.audit("settings.saved", subject=g.user["subject"], ip=client_ip())
    return redirect(url_for("settings", m="saved"))


def scan_unraid():
    denied = _need_admin()
    if denied:
        return denied
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("admin", 10, 600):
        return _too_many()
    if request.form.get("reset") == "1":
        store().set_setting("unraid_scan", "")
        store().audit("unraid.cleared", subject=g.user["subject"], ip=client_ip())
        return redirect(url_for("settings"))
    try:
        result = scan_templates(templates_dir())
    except UnraidError as exc:
        return render_template(
            "settings.html",
            error=str(exc),
            callbacks=_callbacks(),
            values=_settings_values(store()),
            unraid=_unraid_view(),
        ), 400
    store().set_setting("unraid_scan", json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    store().audit("unraid.scanned", subject=g.user["subject"], ip=client_ip(), detail=str(len(result["ids"])))
    return redirect(url_for("settings"))


def _unraid_ids() -> list[str]:
    data = _unraid_stored()
    ids = data.get("ids") if isinstance(data, dict) else None
    if not isinstance(ids, list):
        return []
    return [item for item in ids if isinstance(item, str)]


def _unraid_view() -> dict:
    data = _unraid_stored()
    found = data.get("found") if isinstance(data.get("found"), list) else []
    unknown = data.get("unknown") if isinstance(data.get("unknown"), list) else []
    return {"found": found[:40], "unknown": unknown[:40], "active": "ids" in data}


def _unraid_stored() -> dict:
    raw = ""
    try:
        raw = store().get_setting("unraid_scan", "")
        data = json.loads(raw) if raw else {}
    except (ValueError, TypeError, RuntimeError):
        return {}
    return data if isinstance(data, dict) else {}


def audit():
    denied = _need_admin()
    if denied:
        return denied
    rows = []
    for row in store().list_audit():
        item = dict(row)
        item["label"] = AUDIT_LABELS.get(item["action"], item["action"])
        rows.append(item)
    return render_template("audit.html", rows=rows)


def sessions():
    denied = _need_admin()
    if denied:
        return denied
    return render_template("sessions.html", rows=store().list_sessions())


def revoke_session(session_id: str):
    denied = _need_admin()
    if denied:
        return denied
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not all(ch.isalnum() or ch in "-_" for ch in session_id):
        abort(404)
    store().delete_session(session_id)
    if g.user and g.user["id"] == session_id:
        response = redirect(url_for("home"))
        _clear(response, SESSION_COOKIE)
        return response
    store().audit("session.revoked", subject=g.user["subject"], ip=client_ip())
    return redirect(url_for("sessions", m="revoked"))


def app_session_script():
    if not g.user:
        return Response(status=401)
    app_row = store().app_by_host(request.host)
    cookies = []
    if app_row and app_row.get("enabled") and app_row.get("mode") == "form":
        try:
            ensure_login(app_row, g.user)
        except LoginError:
            pass
        cookies, _updated = store().get_jar(app_row["id"], g.user["subject"])
    body = build_session_script(app_row or {}, cookies)
    g.proxied = True
    response = Response(body, mimetype="text/javascript; charset=utf-8")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def app_login():
    data = store()
    app_row = data.app_by_host(request.host)
    if not app_row or not app_row.get("enabled"):
        return render_template("simple.html", title="Nicht gefunden", text="Diese Adresse ist FormGate nicht bekannt."), 404
    nxt = safe_next(request.values.get("next"))
    if g.user and request.method == "GET":
        return redirect(nxt)
    if request.method == "GET":
        return render_template("app_login.html", app=app_row, next_path=nxt, error="")
    if not _paced("device", 20, 600):
        return _too_many()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    found = data.authenticate_app_password(app_row["id"], username, password)
    if not found or not user_allowed(app_row, found):
        data.audit("device.denied", ip=client_ip(), app_id=app_row["id"])
        return render_template("app_login.html", app=app_row, next_path=nxt, error="Benutzername oder App-Passwort ist falsch."), 401
    session = data.create_session(
        subject=found["subject"],
        username=found["username"],
        email=found["email"],
        display_name=found["display_name"],
        groups=found["groups"],
        ip=client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
    )
    data.audit("device.login", subject=found["subject"], ip=client_ip(), app_id=app_row["id"])
    response = redirect(nxt)
    _plant(response, SESSION_COOKIE, session["id"], 60 * 60 * 24 * 7)
    return response


def login():
    data = store()
    if g.user:
        return redirect(safe_next(request.args.get("next")))
    if not data.oidc_ready():
        return render_template("simple.html", title="Noch nicht eingerichtet", text="FormGate hat noch keine Verbindung zu Pocket ID."), 503
    if not _host_allowed(data):
        return _wrong_host(data)
    if not _paced("login", 30, 600):
        return _too_many()
    try:
        meta = _metadata(data)
    except OidcError as exc:
        return render_template("simple.html", title="Anmeldung nicht möglich", text=str(exc)), 502
    pkce = new_pkce()
    redirect_uri = f"{external_scheme()}://{request.host}/_formgate/callback"
    target = authorization_url(
        meta,
        client_id=data.get_setting("oidc_client_id"),
        redirect_uri=redirect_uri,
        pkce=pkce,
    )
    txn = data.create_txn(
        state=pkce["state"],
        nonce=pkce["nonce"],
        verifier=pkce["verifier"],
        next_path=safe_next(request.args.get("next")),
        host=request.host,
        redirect_uri=redirect_uri,
    )
    response = redirect(target)
    _plant(response, TXN_COOKIE, txn, 600)
    return response


def callback():
    data = store()
    if not data.oidc_ready():
        return render_template("simple.html", title="Noch nicht eingerichtet", text="FormGate hat noch keine Verbindung zu Pocket ID."), 503
    if not _host_allowed(data):
        return _wrong_host(data)
    if not _paced("callback", 30, 600):
        return _too_many()
    if request.args.get("error"):
        data.audit("oidc.denied", ip=client_ip(), detail="abgelehnt")
        return render_template("simple.html", title="Anmeldung abgelehnt", text="Pocket ID hat die Anmeldung abgelehnt."), 401
    txn = data.pop_txn(request.cookies.get(TXN_COOKIE, ""))
    state = request.args.get("state", "")
    if not txn or len(state) != len(txn["state"]) or not secrets.compare_digest(state, txn["state"]):
        return render_template("simple.html", title="Anmeldung ungültig", text="Die Anmeldung ist abgelaufen. Starte sie erneut."), 400
    if not same_host(txn["host"], request.host):
        return render_template("simple.html", title="Anmeldung ungültig", text="Die Anmeldung gehört zu einer anderen Adresse."), 400
    code = request.args.get("code", "")
    if not code or len(code) > 2048:
        return render_template("simple.html", title="Anmeldung ungültig", text="Pocket ID hat keinen Code geliefert."), 400
    try:
        meta = _metadata(data)
        tokens = exchange_code(
            meta,
            code=code,
            redirect_uri=txn["redirect_uri"],
            client_id=data.get_setting("oidc_client_id"),
            client_secret=data.client_secret(),
            verifier=txn["verifier"],
        )
        claims = decode_id_token(
            tokens["id_token"],
            fetch_jwks(meta),
            issuer=data.get_setting("oidc_issuer").rstrip("/"),
            audience=data.get_setting("oidc_client_id"),
            nonce=txn["nonce"],
        )
        info = fetch_userinfo(meta, tokens.get("access_token", ""))
    except OidcError as exc:
        data.audit("oidc.denied", ip=client_ip(), detail="token")
        return render_template("simple.html", title="Anmeldung ungültig", text=str(exc)), 401
    if info.get("sub") and str(info.get("sub")) != str(claims.get("sub")):
        return render_template("simple.html", title="Anmeldung ungültig", text="Die Benutzerdaten passen nicht zum Token."), 401
    merged = dict(claims)
    if "groups" in info:
        merged["groups"] = info["groups"]
    for key in ("name", "email", "preferred_username"):
        if info.get(key) and not merged.get(key):
            merged[key] = info[key]
    groups = groups_from(merged)
    if not data.admin_subjects() and not data.admin_groups():
        data.claim_first_admin(str(claims["sub"]))
    session = data.create_session(
        subject=str(claims["sub"]),
        username=str(merged.get("preferred_username", ""))[:120],
        email=str(merged.get("email", ""))[:200],
        display_name=display_name(merged),
        groups=groups,
        ip=client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
        id_token=tokens["id_token"] if len(tokens["id_token"]) <= 20000 else "",
    )
    data.audit("oidc.login", subject=session["subject"], ip=client_ip())
    response = redirect(safe_next(txn["next_path"]))
    _plant(response, SESSION_COOKIE, session["id"], 60 * 60 * 24 * 7)
    _clear(response, TXN_COOKIE)
    return response


def logout():
    if not g.user or not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    data = store()
    token = data.id_token(g.user["id"])
    subject = g.user["subject"]
    data.delete_session(g.user["id"])
    data.audit("session.logout", subject=subject, ip=client_ip())
    target = _end_session(data, token)
    if target:
        response = redirect(target)
    else:
        response = current_app.make_response(render_template("logged_out.html"))
    _clear(response, SESSION_COOKIE)
    _clear(response, TXN_COOKIE)
    return response


def _save_oidc(data, *, require_secret: bool) -> dict:
    issuer = (request.form.get("issuer") or "").strip().rstrip("/")
    client_id = (request.form.get("client_id") or "").strip()
    if not issuer or len(issuer) > 300 or any(ch in issuer for ch in "\r\n\x00 "):
        raise ValueError("Die Issuer-Adresse fehlt oder ist ungültig.")
    if not client_id or len(client_id) > 200 or any(ch in client_id for ch in "\r\n\x00 "):
        raise ValueError("Die Client-ID fehlt oder ist ungültig.")
    admin_host = (request.form.get("admin_host") or "").strip().lower()
    if not valid_public_host(admin_host):
        raise ValueError("Die Adresse dieser Oberfläche muss ein Hostname sein, ohne https://.")
    secret = request.form.get("client_secret", "")
    if not secret:
        secret = data.client_secret()
    if require_secret and not secret:
        raise ValueError("Das Client-Geheimnis fehlt.")
    if len(secret) > 500:
        raise ValueError("Das Client-Geheimnis ist zu lang.")
    domain = cookie_domain(request.form.get("cookie_domain") or "")
    hours = session_hours(request.form.get("session_hours") or "12")
    groups = groups_from_text(request.form.get("admin_groups") or "")
    discover(
        issuer,
        allow_insecure=current_app.config["ALLOW_INSECURE_OIDC"],
        allow_loopback=current_app.config["ALLOW_LOOPBACK"],
    )
    data.set_setting("oidc_issuer", issuer)
    data.set_setting("oidc_client_id", client_id)
    if secret:
        data.set_client_secret(secret)
    data.set_setting("admin_host", admin_host)
    data.set_setting("cookie_domain", domain)
    data.set_setting("session_hours", str(hours))
    data.set_setting("admin_groups", ", ".join(groups))
    current_app.extensions["discovery"].clear()
    return {"admin_host": admin_host}


def _save_shared_secret(app_id: int, fields: dict, *, creating: bool):
    if fields["mode"] != "form":
        return
    subject = g.user["subject"] if fields["credential_mode"] == "user" else ""
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if len(username) > 200 or any(ch in username for ch in "\r\n\x00"):
        raise ValueError("Der Benutzername ist ungültig.")
    if len(password) > 500:
        raise ValueError("Das Passwort ist zu lang.")
    existing = None if creating else store().credential(app_id, subject)
    if password:
        if not username:
            raise ValueError("Der Benutzername für die Anwendung fehlt.")
        store().set_credential(app_id, subject, username, password)
        store().audit("credential.updated", subject=g.user["subject"], ip=client_ip(), app_id=app_id)
        return
    if username and existing:
        store().set_credential(app_id, subject, username, None)
        store().audit("credential.updated", subject=g.user["subject"], ip=client_ip(), app_id=app_id)
        return
    if username and not existing:
        raise ValueError("Das Passwort für die Anwendung fehlt.")


def _write_user_secret(app_id: int, existing):
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if not username or len(username) > 200 or any(ch in username for ch in "\r\n\x00"):
        raise ValueError("Der Benutzername fehlt oder ist ungültig.")
    if len(password) > 500:
        raise ValueError("Das Passwort ist zu lang.")
    if not password and not existing:
        raise ValueError("Das Passwort fehlt.")
    store().set_credential(app_id, g.user["subject"], username, password or None)


def _settings_values(data) -> dict:
    return {
        "issuer": data.get_setting("oidc_issuer"),
        "client_id": data.get_setting("oidc_client_id"),
        "admin_host": data.get_setting("admin_host"),
        "cookie_domain": data.get_setting("cookie_domain"),
        "session_hours": data.get_setting("session_hours", "12"),
        "admin_groups": data.get_setting("admin_groups"),
    }


def apply_preset():
    denied = _need_admin()
    if denied:
        return denied
    if not _csrf():
        abort(400, "Das Formular ist abgelaufen. Lade die Seite neu.")
    if not _paced("admin", 30, 600):
        return _too_many()
    draft = _display_draft()
    posted_id = (request.form.get("app_id") or "").strip()
    if posted_id.isdigit():
        draft["id"] = int(posted_id)
    preset = preset_by_id(request.form.get("login_preset") or "")
    if not preset:
        return render_template(
            "app_form.html",
            app=draft,
            error="Wähle eine bekannte Anmeldung.",
            callbacks=_callbacks(),
        )
    return render_template(
        "app_form.html",
        app=draft,
        error="",
        callbacks=_callbacks(),
        detected=preset["hint"] + " Die Felder sind eingetragen. Benutzername und Passwort eintragen und speichern.",
    )


def _incoming_form():
    merged = request.form.to_dict(flat=True)
    preset = preset_by_id(merged.get("login_preset") or "")
    if preset:
        merged.update(preset_form(preset))
    return merged


def _display_draft() -> dict:
    draft = _draft()
    preset = preset_by_id(request.form.get("login_preset") or "")
    if not preset:
        return draft
    fields = preset_form(preset)
    draft["mode"] = "form"
    draft["login_path"] = fields["login_path"]
    draft["username_field"] = fields["username_field"]
    draft["password_field"] = fields["password_field"]
    draft["csrf_field"] = fields["csrf_field"]
    draft["success_cookie"] = fields["success_cookie"]
    draft["extra_raw"] = fields["extra_fields"]
    draft["extra_fields"] = json.loads(fields["extra_fields"])
    return draft


def _draft() -> dict:
    extra = (request.form.get("extra_fields") or "").strip()
    return {
        "name": request.form.get("name", ""),
        "public_host": request.form.get("public_host", ""),
        "upstream": request.form.get("upstream", ""),
        "mode": request.form.get("mode", "form"),
        "enabled": request.form.get("enabled") == "1",
        "allowed_groups": [part.strip() for part in (request.form.get("allowed_groups") or "").split(",") if part.strip()],
        "login_path": request.form.get("login_path", "/login"),
        "username_field": request.form.get("username_field", "username"),
        "password_field": request.form.get("password_field", "password"),
        "csrf_field": request.form.get("csrf_field", ""),
        "extra_fields": {},
        "extra_raw": extra,
        "success_cookie": request.form.get("success_cookie", ""),
        "forward_host": request.form.get("forward_host", "upstream"),
        "tls_verify": request.form.get("tls_verify") == "1",
        "credential_mode": request.form.get("credential_mode", "shared"),
        "username": request.form.get("username", ""),
    }


def _own_app(app_id: int) -> dict:
    item = store().app_by_id(app_id)
    if not item:
        abort(404)
    return item


def _need_user():
    if g.user:
        return None
    nxt = request.path or "/"
    if request.query_string:
        nxt += "?" + request.query_string.decode("utf-8", errors="ignore")
    return redirect("/_formgate/login?next=" + quote(safe_next(nxt), safe="/:?&="))


def _need_admin():
    denied = _need_user()
    if denied:
        return denied
    if not is_admin(g.user, store()):
        abort(403)
    return None


def _csrf() -> bool:
    if not g.user:
        return False
    got = request.form.get("csrf", "")
    expected = g.user.get("csrf", "")
    if not got or len(got) != len(expected):
        return False
    return hmac.compare_digest(got, expected)


def _paced(bucket: str, limit: int, window: int) -> bool:
    limiter = current_app.extensions["limiter"]
    ip = client_ip() or "unknown"
    peer = request.remote_addr or "local"
    if not limiter.allow(f"{bucket}:{ip}", limit, window):
        return False
    return limiter.allow(f"{bucket}:peer:{peer}", max(limit * 10, limit), window)


def _too_many():
    return render_template("simple.html", title="Zu viele Versuche", text="Bitte warte einen Moment und versuche es erneut."), 429


def _hosts(data) -> set[str]:
    hosts = {normalize_host(data.get_setting("admin_host"))}
    for item in data.list_apps():
        hosts.add(normalize_host(item["public_host"]))
    hosts.discard("")
    return hosts


def _host_allowed(data) -> bool:
    current = normalize_host(request.host)
    return any(same_host(current, host) for host in _hosts(data))


def _wrong_host(data):
    admin = data.get_setting("admin_host") or "—"
    callback = f"{external_scheme()}://{request.host}/_formgate/callback"
    text = (
        f"Der Browser ist über {request.host} gekommen, eingerichtet ist {admin}. "
        f"Öffne die eingerichtete Adresse direkt. In Pocket ID muss die Callback-URL exakt {callback} lauten, "
        f"wenn du FormGate unter dieser Adresse öffnest."
    )
    return render_template("simple.html", title="Falsche Adresse", text=text), 400


def _callbacks() -> list[str]:
    data = store()
    scheme = external_scheme()
    admin = data.get_setting("admin_host")
    urls = []
    seen = set()
    if admin:
        urls.append(f"{scheme}://{admin}/_formgate/callback")
        seen.add(normalize_host(admin))
    for item in data.list_apps():
        host = item["public_host"]
        if normalize_host(host) in seen:
            continue
        seen.add(normalize_host(host))
        urls.append(f"https://{host}/_formgate/callback")
    return urls


def _metadata(data):
    issuer = data.get_setting("oidc_issuer").rstrip("/")
    cache = current_app.extensions["discovery"]
    found = cache.get(issuer)
    now = time.monotonic()
    if found and now - found[0] < 600:
        return found[1]
    meta = discover(
        issuer,
        allow_insecure=current_app.config["ALLOW_INSECURE_OIDC"],
        allow_loopback=current_app.config["ALLOW_LOOPBACK"],
    )
    cache.clear()
    cache[issuer] = (now, meta)
    return meta


def _end_session(data, token: str) -> str:
    if not token:
        return ""
    try:
        meta = _metadata(data)
    except OidcError:
        return ""
    endpoint = str(meta.get("end_session_endpoint") or "")
    if not endpoint or (urlsplit(endpoint).hostname or "").lower() != (urlsplit(data.get_setting("oidc_issuer")).hostname or "").lower():
        return ""
    join = "&" if "?" in endpoint else "?"
    return endpoint + join + urlencode({"id_token_hint": token})


def _domain():
    value = store().get_setting("cookie_domain")
    return value or None


def _plant(response, name: str, value: str, max_age: int):
    response.set_cookie(
        name,
        value,
        max_age=max_age,
        httponly=True,
        secure=cookie_secure(),
        samesite="Lax",
        path="/",
        domain=_domain(),
    )


def _clear(response, name: str):
    response.delete_cookie(name, path="/", domain=_domain(), samesite="Lax", secure=cookie_secure(), httponly=True)


def _remove_setup_file():
    path = current_app.extensions["config_dir"] / "setup-token.txt"
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
