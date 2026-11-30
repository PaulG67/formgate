import logging
import os
import secrets
from pathlib import Path

from flask import Flask, abort, g, request

from app.crypto import VaultError, load_or_create_key
from app.proxy import handle_proxy
from app.security import Limiter, SESSION_COOKIE, apply_admin_headers, external_scheme, same_host
from app.store import Store, token_hash
from app.version import VERSION

log = logging.getLogger("formgate")


def create_app(
    config_dir: Path,
    *,
    trust_proxy: bool | None = None,
    allow_loopback: bool | None = None,
    allow_insecure_oidc: bool | None = None,
    testing: bool = False,
) -> Flask:
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    app = Flask(__name__, static_url_path="/_formgate/static")
    app.config["TESTING"] = testing
    app.config["MAX_CONTENT_LENGTH"] = None
    app.config["TRUST_PROXY"] = _env_flag("TRUST_PROXY", "1") if trust_proxy is None else trust_proxy
    app.config["ALLOW_LOOPBACK"] = _env_flag("ALLOW_LOOPBACK", "0") if allow_loopback is None else allow_loopback
    app.config["ALLOW_INSECURE_OIDC"] = (
        _env_flag("ALLOW_INSECURE_OIDC", "0") if allow_insecure_oidc is None else allow_insecure_oidc
    )
    app.config["COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "auto").strip() or "auto"
    app.config["JSON_AS_ASCII"] = False
    try:
        key = load_or_create_key(config_dir / "vault.key")
    except VaultError:
        log.exception("Tresor-Schlüssel")
        raise
    store = Store(config_dir / "formgate.db", key)
    _ensure_setup_token(store, config_dir)
    app.extensions["store"] = store
    app.extensions["limiter"] = Limiter()
    app.extensions["discovery"] = {}
    app.extensions["config_dir"] = config_dir

    from app.views import register

    register(app)

    @app.before_request
    def load_user():
        g.user = None
        g.proxied = False
        g.on_admin = _on_admin(store)
        g.on_portal = store.portal_by_host(request.host) is not None
        session_id = request.cookies.get(SESSION_COOKIE, "")
        if not session_id:
            return None
        row = store.get_session(session_id)
        if not row:
            return None
        g.user = {
            "id": row["id"],
            "subject": row["subject"],
            "username": row["username"],
            "email": row["email"],
            "display_name": row["display_name"],
            "groups": row["groups"],
            "csrf": row["csrf"],
        }
        return None

    @app.before_request
    def dispatch():
        if request.path == "/health" and store.app_by_host(request.host) is None:
            return None
        if request.path.startswith("/_formgate"):
            _limit_body()
            return None
        app_row = store.app_by_host(request.host)
        if app_row:
            if not app_row["enabled"]:
                from app.proxy import _page

                return _page("Nicht aktiv", "Diese Anwendung ist in FormGate ausgeschaltet.", 403)
            return handle_proxy(app_row)
        if store.portal_by_host(request.host):
            if request.path != "/":
                from app.proxy import _page

                return _page("Nicht gefunden", "Diese Seite gibt es nicht.", 404)
            from app.views import launcher

            return launcher()
        _limit_body()
        if store.oidc_ready() and not g.on_admin:
            from app.proxy import _page

            return _page("Nicht gefunden", "Diese Adresse ist FormGate nicht bekannt.", 404)
        return None

    @app.after_request
    def harden(response):
        if getattr(g, "proxied", False):
            return response
        return apply_admin_headers(response)

    @app.errorhandler(400)
    def bad(error):
        from flask import render_template

        return render_template("simple.html", title="Ungültige Anfrage", text=error.description or "Die Anfrage war ungültig."), 400

    @app.errorhandler(413)
    def too_large(_error):
        from flask import render_template

        return render_template("simple.html", title="Zu gross", text="Diese Anfrage ist zu gross."), 413

    @app.errorhandler(404)
    def missing(_error):
        from flask import render_template

        return render_template("simple.html", title="Nicht gefunden", text="Diese Seite gibt es nicht."), 404

    @app.errorhandler(Exception)
    def unexpected(error):
        from werkzeug.exceptions import HTTPException

        if isinstance(error, HTTPException):
            return error
        if app.config.get("TESTING"):
            raise error
        app.logger.exception("unerwarteter Fehler")
        from flask import render_template

        return render_template("simple.html", title="Fehler", text="Unerwarteter Fehler."), 500

    @app.context_processor
    def shell():
        from app.views import is_admin

        user = getattr(g, "user", None)
        return {
            "me": user,
            "is_admin": bool(user and is_admin(user, store)),
            "on_admin": getattr(g, "on_admin", False),
            "on_portal": getattr(g, "on_portal", False),
            "version": VERSION,
            "scheme": external_scheme(),
        }

    if not testing:
        log.info("FormGate %s bereit", VERSION)
        token_file = config_dir / "setup-token.txt"
        if not store.oidc_ready() and token_file.exists():
            log.info("Setup-Token liegt in %s", token_file)
    return app


def _on_admin(store: Store) -> bool:
    if not store.oidc_ready():
        return True
    return same_host(request.host, store.get_setting("admin_host"))


def _limit_body():
    if request.content_length and request.content_length > 1_000_000:
        abort(413)


def _ensure_setup_token(store: Store, config_dir: Path):
    if store.oidc_ready():
        return
    env = os.environ.get("SETUP_TOKEN", "").strip()
    if env:
        store.set_setting("setup_hash", token_hash(env))
        store.set_setting("setup_source", "env")
        return
    path = config_dir / "setup-token.txt"
    if store.get_setting("setup_hash") and path.exists():
        store.set_setting("setup_source", "file")
        return
    token = secrets.token_urlsafe(18)
    path.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    store.set_setting("setup_hash", token_hash(token))
    store.set_setting("setup_source", "file")


def _env_flag(name: str, default: str) -> bool:
    return os.environ.get(name, default).strip() == "1"
