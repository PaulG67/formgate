import base64
import gzip
import json
import re
import threading
import time
from base64 import urlsafe_b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.crypto import decrypt, encrypt
from app.factory import create_app
from app.formdetect import DetectError, detect_login_form
from app.forms import FIELD_NAME
from app.htmlform import hidden_inputs
from app.logins import LOGIN_PRESETS, preset_by_id
from app.unraid import UnraidError, scan_templates, templates_dir
from app.oidc import OidcError, decode_id_token
from app.proxy import _rewrite_location
from app.security import SESSION_COOKIE, host_is_safe, safe_next


PASSWORD = "s3cret-vault-pass-9f3a7c"
SECRET = "client-secret-value-77"


def test_safe_next_blocks_open_redirects():
    assert safe_next("/files") == "/files"
    assert safe_next("https://evil.test/phish") == "/"
    assert safe_next("//evil.test") == "/"
    assert safe_next("/\\evil.test") == "/"
    assert safe_next("/ok\r\nSet-Cookie") == "/"
    assert safe_next("") == "/"


def test_loopback_and_metadata_are_blocked():
    assert host_is_safe("127.0.0.1", allow_loopback=False) is False
    assert host_is_safe("127.0.0.1", allow_loopback=True) is True
    assert host_is_safe("169.254.169.254", allow_loopback=True) is False
    assert host_is_safe("metadata.google.internal", allow_loopback=True) is False


def test_ciphertext_is_bound_to_its_purpose():
    key = b"k" * 32
    blob = encrypt(key, PASSWORD.encode(), b"formgate-password")
    assert decrypt(key, blob, b"formgate-password") == PASSWORD.encode()
    with pytest.raises(Exception):
        decrypt(key, blob, b"formgate-username")


def test_hidden_inputs_and_rejects_none_algorithm():
    fields = hidden_inputs('<form><input type="hidden" name="_token" value="abc"><input type="password"></form>')
    assert fields["_token"] == "abc"
    header = urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=")
    body = urlsafe_b64encode(b'{"sub":"u"}').rstrip(b"=")
    with pytest.raises(OidcError):
        decode_id_token(header.decode() + "." + body.decode() + ".", {"keys": []}, issuer="https://id.example", audience="client", nonce="n")


def test_id_token_must_match_issuer_audience_and_nonce():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    jwk.update({"kid": "k", "alg": "RS256", "use": "sig"})
    now = int(time.time())
    token = jwt.encode(
        {"iss": "https://id.example", "aud": "client", "sub": "user-1", "nonce": "n", "exp": now + 300, "iat": now},
        private,
        algorithm="RS256",
        headers={"kid": "k"},
    )
    claims = decode_id_token(token, {"keys": [jwk]}, issuer="https://id.example", audience="client", nonce="n")
    assert claims["sub"] == "user-1"
    with pytest.raises(OidcError):
        decode_id_token(token, {"keys": [jwk]}, issuer="https://other.example", audience="client", nonce="n")
    with pytest.raises(OidcError):
        decode_id_token(token, {"keys": [jwk]}, issuer="https://id.example", audience="client", nonce="other")


def test_finished_setup_does_not_end_on_a_missing_page(tmp_path):
    app = create_app(tmp_path, trust_proxy=False, testing=True)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_setting("admin_host", "192.168.0.248")
    client = app.test_client()
    again = client.get("/setup", base_url="http://192.168.0.248:8795")
    assert again.status_code == 302
    assert again.headers["Location"].endswith("/_formgate/login?next=/")
    returned = client.get("/setup?code=abc&state=xyz", base_url="http://192.168.0.248:8795")
    assert returned.status_code != 404
    assert "Diese Seite gibt es nicht".encode() not in returned.data


def test_setup_rejects_a_wrong_token(tmp_path):
    app = create_app(tmp_path, allow_loopback=True, allow_insecure_oidc=True, testing=True)
    client = app.test_client()
    response = client.post("/setup", data={"setup_token": "nope", "issuer": "http://127.0.0.1", "client_id": "c", "client_secret": "s", "admin_host": "localhost"})
    assert response.status_code == 401
    assert b"Traceback" not in response.data
    assert b"nope" not in response.data


def test_login_and_proxy_keep_secrets_server_side(tmp_path):
    upstream = _upstream()
    app = create_app(tmp_path, allow_loopback=True, trust_proxy=False, testing=True)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    app_id = data.save_app(
        {
            "name": "Dateien",
            "public_host": "files.test",
            "upstream": f"http://127.0.0.1:{upstream.server_port}",
            "mode": "form",
            "enabled": True,
            "allowed_groups": [],
            "login_path": "/login",
            "username_field": "user",
            "password_field": "pw",
            "csrf_field": "_token",
            "extra_fields": {},
            "success_cookie": "",
            "forward_host": "upstream",
            "tls_verify": True,
            "credential_mode": "shared",
        }
    )
    data.set_credential(app_id, "", "ada", PASSWORD)
    session = data.create_session(
        subject="user-1",
        username="ada",
        email="ada@example.com",
        display_name="Ada",
        groups=["familie"],
        ip="127.0.0.1",
        user_agent="test",
    )
    client = app.test_client()
    client.set_cookie(SESSION_COOKIE, session["id"], domain="files.test")
    response = client.get("/docs", base_url="http://files.test")
    assert response.status_code == 200
    assert b"GEHEIM" in response.data
    assert b"Content-Security-Policy" not in response.headers
    assert response.headers.get("Set-Cookie") is None
    assert all(SESSION_COOKIE not in item for item in upstream.cookies)
    assert any("sid=ok" in item for item in upstream.cookies)
    raw = (tmp_path / "formgate.db").read_bytes()
    assert PASSWORD.encode() not in raw
    assert SECRET.encode() not in raw
    blocked = client.get("/docs", base_url="http://evil.test")
    assert blocked.status_code == 404
    with app.test_request_context("/", base_url="http://files.test"):
        rewritten = _rewrite_location(f"http://127.0.0.1:{upstream.server_port}/docs", data.app_by_id(app_id))
    assert rewritten == "http://files.test/docs"
    upstream.shutdown()


def test_compressed_assets_stay_readable(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/app/assets/app.js"):
                payload = gzip.compress(b'console.log("ok")')
                content_type = "text/javascript; charset=utf-8"
            elif self.path.startswith("/style.css"):
                payload = gzip.compress(f"body{{background:url(http://127.0.0.1:{self.server.server_port}/x)}}".encode())
                content_type = "text/css; charset=utf-8"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    try:
        app = create_app(tmp_path, allow_loopback=True, trust_proxy=False, testing=True)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        data.save_app(
            {
                "name": "Musik",
                "public_host": "music.test",
                "upstream": f"http://127.0.0.1:{server.server_port}",
                "mode": "gate",
                "enabled": True,
                "allowed_groups": [],
                "login_path": "/login",
                "username_field": "username",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {},
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="music.test")
        script = client.get("/app/assets/app.js", base_url="http://music.test")
        assert script.status_code == 200
        assert script.headers.get("Content-Encoding", "").lower() == "gzip"
        assert gzip.decompress(script.data) == b'console.log("ok")'
        style = client.get("/style.css", base_url="http://music.test")
        assert style.status_code == 200
        assert not style.headers.get("Content-Encoding")
        assert b"body{background:url(http://music.test/x)}" in style.data
        anonymous = app.test_client()
        manifest = anonymous.get("/app/manifest.webmanifest", base_url="http://music.test", headers={"Sec-Fetch-Dest": "manifest"})
        assert manifest.status_code == 401
        document = anonymous.get(
            "/app/",
            base_url="http://music.test",
            headers={"Sec-Fetch-Dest": "document", "Accept": "text/html"},
        )
        assert document.status_code == 302
        assert "/_formgate/login" in document.headers["Location"]
    finally:
        server.shutdown()


def test_help_explains_publishing_an_app(tmp_path):
    app = create_app(tmp_path, testing=True, trust_proxy=False)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    data.save_app({
        "name": "Dateien",
        "public_host": "dateien.example.com",
        "upstream": "http://192.168.1.20:8080",
        "mode": "gate",
        "enabled": True,
        "allowed_groups": [],
        "login_path": "/login",
        "username_field": "username",
        "password_field": "password",
        "csrf_field": "",
        "extra_fields": {},
        "success_cookie": "",
        "forward_host": "upstream",
        "tls_verify": True,
        "credential_mode": "shared",
    })
    client = app.test_client()
    locked = client.get("/help", base_url="http://admin.test")
    assert locked.status_code == 302
    assert "/_formgate/login" in locked.headers["Location"]
    session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
    client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
    page = client.get("/help", base_url="http://admin.test")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "Overwrite Host Header" in text
    assert "Authentication Provider" in text
    assert "http://192.168.0.248:8795" in text
    assert "https://dateien.example.com/_formgate/callback" in text
    assert "8795" in text


def test_saved_password_is_used_when_checking_the_connection(tmp_path):
    app = create_app(tmp_path, testing=True, trust_proxy=False)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    app_id = data.save_app({
        "name": "Dateien",
        "public_host": "files.test",
        "upstream": "http://192.168.1.40:8080",
        "mode": "form",
        "enabled": True,
        "allowed_groups": [],
        "login_path": "/login",
        "username_field": "username",
        "password_field": "password",
        "csrf_field": "",
        "extra_fields": {},
        "success_cookie": "",
        "forward_host": "upstream",
        "tls_verify": True,
        "credential_mode": "user",
    })
    session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
    client = app.test_client()
    client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
    saved = client.post(
        f"/apps/{app_id}",
        data={
            "csrf": session["csrf"],
            "name": "Dateien",
            "public_host": "files.test",
            "upstream": "http://192.168.1.40:8080",
            "mode": "form",
            "enabled": "1",
            "credential_mode": "user",
            "username": "shelf-user",
            "password": PASSWORD,
            "login_path": "/login",
            "username_field": "username",
            "password_field": "password",
        },
        base_url="http://admin.test",
    )
    assert saved.status_code == 302
    stored = data.credential(app_id, "user-1")
    assert stored["username"] == "shelf-user"
    assert stored["password"] == PASSWORD
    checked = client.post(f"/apps/{app_id}/test", data={"csrf": session["csrf"]}, base_url="http://admin.test")
    assert "no-creds" not in checked.headers["Location"]
    assert "no-shared-creds" not in checked.headers["Location"]


def test_detect_reads_login_fields_from_the_app(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    page = """<form method="post" action="/login">
<input type="hidden" name="_token" value="abc">
<input type="email" name="user">
<input type="password" name="pass">
<input type="checkbox" name="remember" value="1" checked>
</form>"""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            host = self.headers.get("Host", "")
            if self.path.startswith("/login") and host == "127.0.0.1":
                body = page.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Set-Cookie", "prelogin=1; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        response = client.post(
            "/apps/detect",
            data={
                "csrf": session["csrf"],
                "name": "Dateien",
                "public_host": "127.0.0.1",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": "1",
                "credential_mode": "shared",
                "login_path": "/login",
                "username_field": "username",
                "password_field": "password",
            },
            base_url="http://admin.test",
        )
        assert response.status_code == 200
        text = response.get_data(as_text=True)
        assert "Abgeschlossen. Login erkannt." in text
        assert "HTML-Formular mit Benutzer und Passwort erkannt." in text
        assert 'value="user"' in text
        assert 'value="pass"' in text
        assert 'value="_token"' in text
        assert "remember" in text
        assert "Erfolgs-Cookie bleibt leer" in text
        assert "prelogin" in text
        assert 'value="public" selected' in text or "selected" in text
        assert 'name="tls_verify"' in text
        assert 'name="tls_verify" value="1" checked' not in text
    finally:
        server.shutdown()


def test_loose_fields_and_script_login_are_read():
    from app.formdetect import parse_login_form, parse_script_login

    loose = parse_login_form('<div><input type="email" name="user"><input type="password" name="secret"></div>')
    assert loose["username_field"] == "user"
    assert loose["password_field"] == "secret"
    script = """
    function login(user, pass) {
      return fetch("/api/session", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email: user, password: pass})
      }).then(function (r) { return r.json(); }).then(function (data) {
        localStorage.setItem("accessToken", data.access_token);
        localStorage.setItem("is-authenticated", "true");
      });
    }
    function auth(headers) {
      headers["Authorization"] = "Bearer " + localStorage.getItem("accessToken");
    }
    """
    found = parse_script_login(script)
    assert found["login_path"] == "/api/session"
    assert found["username_field"] == "email"
    assert found["password_field"] == "password"
    assert found["token_field"] == "access_token"
    assert found["header"] == "Authorization"
    assert ["accessToken", "access_token"] in found["store"]
    assert ["is-authenticated", "=true"] in found["store"]


def test_script_login_is_detected_and_replayed(tmp_path):
    page = '<!DOCTYPE html><html><body><div id="app"></div><script src="/assets/app.js"></script></body></html>'
    script = """
    function login(user, pass) {
      return fetch("/api/session", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email: user, password: pass})}).then(function (r) { return r.json(); })
        .then(function (data) { localStorage.setItem("accessToken", data.access_token); });
    }
    function auth(headers) { headers["Authorization"] = "Bearer " + localStorage.getItem("accessToken"); }
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append((self.path, self.headers.get("Authorization", "")))
            if self.path.startswith("/assets/app.js"):
                body = script.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/app"):
                body = page.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/api/items") and self.headers.get("Authorization") == "Bearer app-token":
                body = b"ITEM"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(401)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            self.server.content_type = self.headers.get("Content-Type", "")
            if self.path.startswith("/api/session"):
                data = json.loads(raw.decode("utf-8"))
                if data.get("email") == "ada" and data.get("password") == PASSWORD:
                    body = json.dumps({"access_token": "app-token", "name": "Ada"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self.send_response(401)
            self.end_headers()

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.seen = []
    server.content_type = ""
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        detected = client.post(
            "/apps/detect",
            data={
                "csrf": session["csrf"],
                "name": "App",
                "public_host": f"127.0.0.1:{port}",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": "1",
                "credential_mode": "shared",
                "login_path": "/app/",
            },
            base_url="http://admin.test",
        )
        assert detected.status_code == 200
        text = detected.get_data(as_text=True)
        assert 'value="/api/session"' in text
        assert 'value="email"' in text
        assert 'value="password"' in text
        assert "formgate_login" in text
        assert "formgate_header" in text
        assert "accessToken" in text
        assert "Skript-Anmeldung erkannt" in text
        assert "Abgeschlossen. Login erkannt." in text
        assert "Anmeldung im Skript erkannt." in text
        app_id = data.save_app(
            {
                "name": "App",
                "public_host": "app.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": "/api/session",
                "username_field": "email",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {
                    "formgate_login": "json",
                    "formgate_token": "access_token",
                    "formgate_header": "Authorization",
                    "formgate_prefix": "Bearer",
                    "formgate_store": '[["accessToken","access_token"]]',
                },
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client.set_cookie(SESSION_COOKIE, session["id"], domain="app.test")
        opened = client.get("/app/", base_url="http://app.test")
        assert opened.status_code == 200
        html = opened.get_data(as_text=True)
        assert "localStorage.setItem" in html
        assert PASSWORD not in html
        assert server.content_type.startswith("application/json")
        sent = json.loads(server.posted.decode("utf-8"))
        assert sent["email"] == "ada"
        assert sent["password"] == PASSWORD
        item = client.get("/api/items", base_url="http://app.test")
        assert item.status_code == 200
        assert item.get_data() == b"ITEM"
    finally:
        server.shutdown()


def test_navidrome_login_is_detected_and_replayed(tmp_path):
    page = """<!DOCTYPE html><html><head><title>Navidrome</title>
<script>window.__APP_CONFIG__ = "{\\"firstTime\\":false}"</script>
</head><body><div id="root"></div></body></html>"""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append(
                (self.path, self.headers.get("Cookie", ""), self.headers.get("X-ND-Authorization", ""))
            )
            if self.path.startswith("/app"):
                body = page.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/api/song") and self.headers.get("X-ND-Authorization") == "Bearer nd-token":
                body = b"TRACK"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(401)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            self.server.content_type = self.headers.get("Content-Type", "")
            if self.path.startswith("/auth/login"):
                data = json.loads(raw.decode("utf-8"))
                if data.get("username") == "ada" and data.get("password") == PASSWORD:
                    body = json.dumps(
                        {
                            "token": "nd-token",
                            "id": "u1",
                            "name": "Ada",
                            "username": "ada",
                            "isAdmin": False,
                            "subsonicSalt": "salt",
                            "subsonicToken": "tok",
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self.send_response(401)
            self.end_headers()

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.seen = []
    server.content_type = ""
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        detected = client.post(
            "/apps/detect",
            data={
                "csrf": session["csrf"],
                "name": "Musik",
                "public_host": f"127.0.0.1:{port}",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": "1",
                "credential_mode": "shared",
                "login_path": "/app/#/login",
            },
            base_url="http://admin.test",
        )
        assert detected.status_code == 200
        text = detected.get_data(as_text=True)
        assert 'value="/auth/login"' in text
        assert 'value="username"' in text
        assert 'value="password"' in text
        assert "formgate_login" in text
        assert "navidrome" in text
        assert "Navidrome erkannt" in text
        assert "Abgeschlossen. Login erkannt." in text
        app_id = data.save_app(
            {
                "name": "Musik",
                "public_host": "music.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": "/auth/login",
                "username_field": "username",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {"formgate_login": "navidrome"},
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client.set_cookie(SESSION_COOKIE, session["id"], domain="music.test")
        opened = client.get("/app/", base_url="http://music.test")
        assert opened.status_code == 200
        html = opened.get_data(as_text=True)
        assert "localStorage.setItem('token'" in html
        assert "is-authenticated" in html
        encoded = html.split("atob(", 1)[1].split(")", 1)[0]
        session_json = json.loads(base64.b64decode(json.loads(encoded)))
        assert session_json["token"] == "nd-token"
        assert session_json["username"] == "ada"
        assert PASSWORD not in html
        assert server.content_type.startswith("application/json")
        assert b'"username": "ada"' in server.posted or b'"username":"ada"' in server.posted
        song = client.get("/api/song", base_url="http://music.test")
        assert song.status_code == 200
        assert song.get_data() == b"TRACK"
        forwarded = [item for item in server.seen if item[0].startswith("/api/song")]
        assert forwarded
        assert "formgate-nd" not in forwarded[-1][1]
        assert forwarded[-1][2] == "Bearer nd-token"
    finally:
        server.shutdown()


def test_seerr_offers_the_login_choice_and_plex_opens_it(tmp_path, monkeypatch):
    settings = json.dumps(
        {
            "initialized": True,
            "applicationTitle": "Seerr",
            "mediaServerType": 1,
            "mediaServerLogin": True,
            "localLogin": True,
        }
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/api/v1/settings/public"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(settings)))
                self.end_headers()
                self.wfile.write(settings)
                return
            if "connect.sid=ok" in self.headers.get("Cookie", ""):
                body = b"SEERR"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(401)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            if self.path.startswith("/api/v1/auth/plex"):
                data = json.loads(raw.decode("utf-8"))
                if data.get("authToken") == "plex-token":
                    body = b'{"id":1}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", "connect.sid=ok; Path=/")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self.send_response(401)
            self.end_headers()

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.posted = b""
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        fields = {
            "csrf": session["csrf"],
            "name": "Seerr",
            "public_host": f"127.0.0.1:{port}",
            "upstream": f"http://127.0.0.1:{port}",
            "mode": "form",
            "enabled": "1",
            "credential_mode": "shared",
            "login_path": "/login",
        }
        offered = client.post("/apps/detect", data=fields, base_url="http://admin.test")
        assert offered.status_code == 200
        text = offered.get_data(as_text=True)
        assert "Anmeldung auswählen" in text
        assert 'value="plex"' in text
        assert 'value="local"' in text
        assert "Abgeschlossen. Mehrere Anmeldungen gefunden." in text
        chosen = client.post("/apps/detect", data={**fields, "login_choice": "plex"}, base_url="http://admin.test")
        assert chosen.status_code == 200
        chosen_text = chosen.get_data(as_text=True)
        assert 'value="/api/v1/auth/plex"' in chosen_text
        assert "formgate_login" in chosen_text
        assert "plex" in chosen_text
        assert "Abgeschlossen. Login erkannt." in chosen_text
        monkeypatch.setattr("app.proxy._plex_auth_token", lambda username, password: "plex-token")
        app_id = data.save_app(
            {
                "name": "Seerr",
                "public_host": "seerr.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": "/api/v1/auth/plex",
                "username_field": "username",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {"formgate_login": "plex"},
                "success_cookie": "connect.sid",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client.set_cookie(SESSION_COOKIE, session["id"], domain="seerr.test")
        opened = client.get("/", base_url="http://seerr.test")
        assert opened.status_code == 200
        assert opened.get_data() == b"SEERR"
        assert b"plex-token" not in opened.data
        assert PASSWORD.encode() not in server.posted
        assert b"plex-token" in server.posted
    finally:
        server.shutdown()


def test_admin_post_without_csrf_is_rejected(tmp_path):
    app = create_app(tmp_path, testing=True, trust_proxy=False)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
    client = app.test_client()
    client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
    response = client.post("/settings", data={"issuer": "https://id.example"}, base_url="http://admin.test")
    assert response.status_code == 400


def test_pocket_id_login_creates_an_admin_session(tmp_path):
    oidc = _oidc()
    issuer = f"http://127.0.0.1:{oidc.server_port}"
    app = create_app(tmp_path, allow_loopback=True, allow_insecure_oidc=True, trust_proxy=False, testing=True)
    token = (tmp_path / "setup-token.txt").read_text(encoding="utf-8").strip()
    client = app.test_client()
    saved = client.post(
        "/setup",
        data={
            "setup_token": token,
            "issuer": issuer,
            "client_id": "formgate",
            "client_secret": SECRET,
            "admin_host": "localhost",
            "session_hours": "12",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 302
    started = client.get("/_formgate/login?next=/", follow_redirects=False)
    assert started.status_code == 302
    jumped = httpx.get(started.headers["Location"], follow_redirects=False, timeout=5)
    location = urlsplit(jumped.headers["location"])
    finished = client.get(location.path + "?" + location.query, follow_redirects=False)
    assert finished.status_code == 302
    assert finished.headers["Location"].endswith("/")
    page = client.get("/")
    assert page.status_code == 200
    assert "Anwendungen".encode() in page.data
    assert b"Ada" in page.data
    assert SECRET.encode() not in (tmp_path / "formgate.db").read_bytes()
    assert not (tmp_path / "setup-token.txt").exists()
    oidc.shutdown()


class _Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        self.server.cookies.append(self.headers.get("Cookie", ""))
        if self.path.startswith("/login"):
            body = b'<form><input type="hidden" name="_token" value="abc"><input type="password" name="pw"></form>'
            self._send(200, body)
            return
        if "sid=ok" in self.headers.get("Cookie", ""):
            self._send(200, b"GEHEIM")
            return
        self.send_response(302)
        self.send_header("Location", "/login")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        self.server.posted = raw
        if "user=ada" in raw and f"pw={PASSWORD}" in raw and "_token=abc" in raw:
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", "sid=ok; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(200, b'<input type="password" name="pw">')

    def _send(self, status, body):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        return


class _Oidc(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urlsplit(self.path)
        base = f"http://127.0.0.1:{self.server.server_port}"
        if parts.path == "/.well-known/openid-configuration":
            self._json(
                {
                    "issuer": base,
                    "authorization_endpoint": base + "/authorize",
                    "token_endpoint": base + "/token",
                    "jwks_uri": base + "/jwks",
                    "userinfo_endpoint": base + "/userinfo",
                    "end_session_endpoint": base + "/end",
                }
            )
            return
        if parts.path == "/authorize":
            query = parse_qs(parts.query)
            self.server.nonce = query["nonce"][0]
            state = query["state"][0]
            redirect = query["redirect_uri"][0]
            join = "&" if "?" in redirect else "?"
            self.send_response(302)
            self.send_header("Location", f"{redirect}{join}code=good&state={state}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parts.path == "/jwks":
            self._json({"keys": [self.server.jwk]})
            return
        if parts.path == "/userinfo":
            self._json({"sub": "user-1", "name": "Ada", "email": "ada@example.com", "preferred_username": "ada", "groups": ["familie"]})
            return
        self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        if form.get("code", [""])[0] != "good" or form.get("client_secret", [""])[0] != SECRET:
            self.send_error(400)
            return
        now = int(time.time())
        token = jwt.encode(
            {
                "iss": f"http://127.0.0.1:{self.server.server_port}",
                "aud": "formgate",
                "sub": "user-1",
                "nonce": self.server.nonce,
                "exp": now + 300,
                "iat": now,
                "name": "Ada",
            },
            self.server.private,
            algorithm="RS256",
            headers={"kid": "k"},
        )
        self._json({"access_token": "atk", "id_token": token, "token_type": "Bearer"})

    def _json(self, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        return


def test_known_logins_are_a_closed_selectable_list(tmp_path):
    ids = [item["id"] for item in LOGIN_PRESETS]
    assert len(ids) >= 30
    assert len(ids) == len(set(ids))
    for item in LOGIN_PRESETS:
        assert item["login_path"].startswith("/") and "://" not in item["login_path"]
        assert FIELD_NAME.match(item["username_field"])
        assert FIELD_NAME.match(item["password_field"])
        for key, value in item["extra_fields"].items():
            assert FIELD_NAME.match(key)
            assert isinstance(value, str) and "\n" not in value and "\r" not in value
        assert preset_by_id(item["id"])["label"] == item["label"]
    app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
    client = app.test_client()
    client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
    page = client.get("/apps/new", base_url="http://admin.test")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert '<select name="login_preset">' in text
    assert '<input name="login_preset"' not in text
    for preset_id in ("navidrome", "seerr-plex", "jellyfin", "nextcloud", "qbittorrent", "mealie"):
        assert f'value="{preset_id}"' in text
    filled = client.post(
        "/apps/preset",
        data={
            "csrf": session["csrf"],
            "name": "Filme",
            "public_host": "jelly.test",
            "upstream": "http://192.168.50.40:8096",
            "mode": "form",
            "enabled": "1",
            "credential_mode": "shared",
            "login_preset": "jellyfin",
            "login_path": "/wrong",
        },
        base_url="http://admin.test",
    )
    assert filled.status_code == 200
    filled_text = filled.get_data(as_text=True)
    assert 'value="/Users/AuthenticateByName"' in filled_text
    assert 'value="Username"' in filled_text
    assert 'value="Pw"' in filled_text
    assert "X-Emby-Authorization" in filled_text
    assert "Die Felder sind eingetragen." in filled_text
    saved = client.post(
        "/apps/new",
        data={
            "csrf": session["csrf"],
            "name": "Filme",
            "public_host": "jelly.test",
            "upstream": "http://192.168.50.40:8096",
            "mode": "gate",
            "enabled": "1",
            "credential_mode": "shared",
            "login_preset": "navidrome",
            "login_path": "/wrong",
            "username_field": "nope",
            "password_field": "nope",
            "username": "ada",
            "password": PASSWORD,
        },
        base_url="http://admin.test",
        follow_redirects=False,
    )
    assert saved.status_code == 302
    stored = data.app_by_host("jelly.test")
    assert stored["mode"] == "form"
    assert stored["login_path"] == "/auth/login"
    assert stored["username_field"] == "username"
    assert stored["extra_fields"]["formgate_login"] == "navidrome"
    assert stored["extra_fields"]["formgate_preset"] == "navidrome"


def test_jellyfin_preset_sends_the_media_browser_header(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            self.server.login_header = self.headers.get("X-Emby-Authorization", "")
            if self.path.startswith("/Users/AuthenticateByName"):
                body = json.dumps({"AccessToken": "jelly-token-value-123456", "User": {"Name": "ada"}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            self.server.auth = self.headers.get("Authorization", "")
            if 'Token="jelly-token-value-123456"' in self.server.auth:
                body = b"JELLY"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(401)
            self.end_headers()

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.posted = b""
    server.login_header = ""
    server.auth = ""
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        saved = client.post(
            "/apps/new",
            data={
                "csrf": session["csrf"],
                "name": "Jellyfin",
                "public_host": "jelly.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": "1",
                "credential_mode": "shared",
                "login_preset": "jellyfin",
                "username": "ada",
                "password": PASSWORD,
            },
            base_url="http://admin.test",
        )
        assert saved.status_code == 302
        client.set_cookie(SESSION_COOKIE, session["id"], domain="jelly.test")
        opened = client.get("/", base_url="http://jelly.test")
        assert opened.status_code == 200
        assert opened.get_data() == b"JELLY"
        assert server.login_header.startswith("MediaBrowser ")
        posted = json.loads(server.posted.decode("utf-8"))
        assert posted["Username"] == "ada"
        assert posted["Pw"] == PASSWORD
        assert "MediaBrowser" in server.auth
        assert 'Token="jelly-token-value-123456"' in server.auth
    finally:
        server.shutdown()


def _template(folder, filename, name, image, secret=""):
    secret_xml = f"<Config Name=\"Password\">{secret}</Config>" if secret else ""
    (folder / filename).write_text(
        f"<?xml version=\"1.0\"?><Container><Name>{name}</Name><Repository>{image}</Repository>{secret_xml}</Container>",
        encoding="utf-8",
    )


def test_unraid_templates_narrow_the_known_logins(tmp_path, monkeypatch):
    folder = tmp_path / "templates"
    folder.mkdir()
    _template(folder, "sonarr.xml", "sonarr", "lscr.io/linuxserver/sonarr:latest", "s3cret-template-pass")
    _template(folder, "seerr.xml", "jellyseerr", "ghcr.io/fallenbagel/jellyseerr:latest")
    _template(folder, "jellyfin.xml", "jellyfin", "lscr.io/linuxserver/jellyfin:latest")
    _template(folder, "formgate.xml", "formgate", "ghcr.io/paulg67/formgate:latest")
    _template(folder, "custom.xml", "notes", "ghcr.io/example/customapp:latest")
    (folder / "odd.xml").write_text("<!DOCTYPE foo [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Container><Name>&x;</Name></Container>", encoding="utf-8")
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path / "config"))
    found = scan_templates(folder)
    dumped = json.dumps(found)
    assert "s3cret-template-pass" not in dumped
    assert "passwd" not in dumped
    assert "formgate" not in dumped
    names = {item["name"] for item in found["found"]}
    assert names == {"sonarr", "jellyseerr", "jellyfin"}
    assert "sonarr" in found["ids"]
    assert "jellyfin" in found["ids"]
    assert "seerr-plex" in found["ids"] and "seerr-local" in found["ids"]
    assert "navidrome" not in found["ids"]
    assert found["unknown"] == [{"name": "notes", "image": "ghcr.io/example/customapp:latest"}]
    monkeypatch.setenv("UNRAID_TEMPLATES", str(folder))
    app = create_app(tmp_path / "appdata", allow_loopback=True, testing=True, trust_proxy=False)
    data = app.extensions["store"]
    data.set_setting("oidc_issuer", "https://id.example")
    data.set_setting("oidc_client_id", "client")
    data.set_client_secret(SECRET)
    data.set_setting("admin_host", "admin.test")
    data.set_admin_subjects(["user-1"])
    session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
    client = app.test_client()
    client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
    scanned = client.post("/settings/unraid", data={"csrf": session["csrf"]}, base_url="http://admin.test")
    assert scanned.status_code == 302
    page = client.get("/apps/new", base_url="http://admin.test")
    text = page.get_data(as_text=True)
    assert 'value="sonarr"' in text
    assert 'value="jellyfin"' in text
    assert 'value="seerr-plex"' in text
    assert 'value="navidrome"' not in text
    settings = client.get("/settings", base_url="http://admin.test")
    settings_text = settings.get_data(as_text=True)
    assert "sonarr: Sonarr" in settings_text
    assert "s3cret-template-pass" not in settings_text
    cleared = client.post("/settings/unraid", data={"csrf": session["csrf"], "reset": "1"}, base_url="http://admin.test")
    assert cleared.status_code == 302
    restored = client.get("/apps/new", base_url="http://admin.test")
    assert 'value="navidrome"' in restored.get_data(as_text=True)
    monkeypatch.setenv("UNRAID_TEMPLATES", "/var/run/docker.sock")
    with pytest.raises(UnraidError):
        templates_dir()


def test_grimmory_login_is_detected_and_replayed(tmp_path):
    settings = b'{"oidcEnabled":false,"remoteAuthEnabled":false,"oidcForceOnlyMode":false}'
    health = b'{"data":{"status":"UP","version":"v3.5.1"},"message":"Pong","status":200}'
    page = b"<html><body><app-root></app-root></body></html>"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/api/v1/public-settings"):
                self._send(200, settings, "application/json")
                return
            if self.path.startswith("/api/v1/healthcheck"):
                self._send(200, health, "application/json")
                return
            self.server.auth = self.headers.get("Authorization", "")
            if self.server.auth == "Bearer grimmory-access-token-123":
                self._send(200, page, "text/html")
                return
            self.send_response(401)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            if self.path.startswith("/api/v1/auth/login"):
                data = json.loads(raw.decode("utf-8"))
                if data.get("username") == "ada" and data.get("password") == PASSWORD:
                    body = json.dumps(
                        {
                            "accessToken": "grimmory-access-token-123",
                            "refreshToken": "grimmory-refresh-token-123",
                            "isDefaultPassword": False,
                            "expires": 3600,
                        }
                    ).encode()
                    self._send(200, body, "application/json")
                    return
            self.send_response(401)
            self.end_headers()

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.posted = b""
    server.auth = ""
    port = server.server_port
    try:
        found = detect_login_form(
            f"127.0.0.1:{port}",
            f"http://127.0.0.1:{port}",
            "/login",
            allow_loopback=True,
        )
        assert found["login_path"] == "/api/v1/auth/login"
        assert found["username_field"] == "username"
        assert found["extra_fields"]["formgate_token"] == "accessToken"
        assert "accessToken_Internal" in found["extra_fields"]["formgate_store"]
        assert "refreshToken_Internal" in found["extra_fields"]["formgate_store"]
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        app_id = data.save_app(
            {
                "name": "Grimmory",
                "public_host": "books.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": found["login_path"],
                "username_field": found["username_field"],
                "password_field": found["password_field"],
                "csrf_field": "",
                "extra_fields": found["extra_fields"],
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="books.test")
        opened = client.get("/", base_url="http://books.test")
        assert opened.status_code == 200
        body = opened.get_data(as_text=True)
        stored = " ".join(base64.b64decode(item).decode() for item in re.findall(r'atob\("([^"]+)"\)', body))
        assert "accessToken_Internal" in stored
        assert "grimmory-access-token-123" in stored
        assert "refreshToken_Internal" in stored
        assert 'src="/_formgate/session.js"' in body
        script = client.get("/_formgate/session.js", base_url="http://books.test")
        assert script.status_code == 200
        assert "javascript" in script.content_type
        script_text = script.get_data(as_text=True)
        script_stored = " ".join(base64.b64decode(item).decode() for item in re.findall(r'atob\("([^"]+)"\)', script_text))
        assert "accessToken_Internal" in script_stored
        assert "grimmory-access-token-123" in script_stored
        assert client.get("/ngsw-worker.js", base_url="http://books.test").status_code == 404
        assert server.auth == "Bearer grimmory-access-token-123"
        posted = json.loads(server.posted.decode("utf-8"))
        assert posted == {"username": "ada", "password": PASSWORD}
    finally:
        server.shutdown()


def test_homarr_login_is_detected_and_replayed(tmp_path):
    providers = json.dumps(
        {"credentials": {"id": "credentials", "name": "Credentials", "type": "credentials"}}
    ).encode()
    home = b"<html><head><title>Homarr</title></head><body></body></html>"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/api/auth/providers":
                self._send(200, providers, "application/json")
                return
            if path == "/api/auth/csrf":
                body = b'{"csrfToken":"csrf-body"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "homarr.csrf-token=csrf-body|hash; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.server.seen = self.headers.get("Cookie", "")
            self._send(200, home, "text/html")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            self.server.login_cookie = self.headers.get("Cookie", "")
            fields = parse_qs(raw.decode("utf-8"))
            ok = (
                urlsplit(self.path).path == "/api/auth/callback/credentials"
                and fields.get("name") == ["ada"]
                and fields.get("password") == [PASSWORD]
                and fields.get("csrfToken") == ["csrf-body"]
                and "homarr.csrf-token" in self.server.login_cookie
                and "csrf-body" in self.server.login_cookie
            )
            body = b'{"url":"http://board.test/"}' if ok else b'{"url":"http://board.test/api/auth/signin?error=CredentialsSignin"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if ok:
                self.send_header("Set-Cookie", "homarr.session-token=session-ok; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.seen = ""
    server.posted = b""
    server.login_cookie = ""
    port = server.server_port
    try:
        found = detect_login_form(
            f"127.0.0.1:{port}",
            f"http://127.0.0.1:{port}",
            "/login",
            allow_loopback=True,
        )
        assert found["login_path"] == "/api/auth/callback/credentials"
        assert found["username_field"] == "name"
        assert found["password_field"] == "password"
        assert found["extra_fields"]["formgate_login"] == "homarr"
        assert found["extra_fields"]["formgate_provider"] == "credentials"
        assert found["success_cookie"] == ""
        preset = preset_by_id("homarr")
        assert preset["username_field"] == "name"
        assert preset["extra_fields"]["formgate_provider"] == "credentials"
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        app_id = data.save_app(
            {
                "name": "Homarr",
                "public_host": "board.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": found["login_path"],
                "username_field": found["username_field"],
                "password_field": found["password_field"],
                "csrf_field": "",
                "extra_fields": found["extra_fields"],
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="board.test")
        opened = client.get("/", base_url="http://board.test")
        assert opened.status_code == 200
        assert b"name=ada" in server.posted
        assert "session-ok" in server.seen
    finally:
        server.shutdown()


def test_homarr_detection_follows_the_offered_login(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/api/auth/providers":
                self._send(200, self.server.providers, "application/json")
                return
            self._send(200, self.server.home, "text/html")

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    both = json.dumps(
        {
            "credentials": {"id": "credentials", "name": "Credentials", "type": "credentials"},
            "ldap": {"id": "ldap", "name": "Ldap", "type": "credentials"},
        }
    ).encode()
    oidc = json.dumps(
        {"oidc": {"id": "oidc", "name": "OIDC", "type": "oidc"}}
    ).encode()
    foreign = json.dumps(
        {"credentials": {"id": "credentials", "name": "Credentials", "type": "credentials"}}
    ).encode()
    server = _serve(Handler)
    port = server.server_port
    try:
        server.providers = both
        server.home = b"<html><title>Homarr</title></html>"
        choice = detect_login_form(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}", "/login", allow_loopback=True)
        assert choice["app_kind"] == "choice"
        assert [item["id"] for item in choice["choices"]] == ["credentials", "ldap"]
        picked = detect_login_form(
            f"127.0.0.1:{port}",
            f"http://127.0.0.1:{port}",
            "/login",
            allow_loopback=True,
            choice="ldap",
        )
        assert picked["login_path"] == "/api/auth/callback/ldap"
        assert picked["extra_fields"]["formgate_provider"] == "ldap"
        server.providers = oidc
        with pytest.raises(DetectError, match="Identitätsanbieter"):
            detect_login_form(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}", "/login", allow_loopback=True)
        server.providers = foreign
        server.home = b"<html><title>Peanut</title></html>"
        with pytest.raises(DetectError, match="kein Login"):
            detect_login_form(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}", "/login", allow_loopback=True)
    finally:
        server.shutdown()


def test_open_analysis_reads_fields_encoding_and_csrf(tmp_path):
    page = '<!DOCTYPE html><html><body><div id="app"></div><script src="/assets/app.js"></script></body></html>'
    script = """
    async function login(user, pass) {
      const csrf = await fetch("/api/auth/csrf").then(function (r) { return r.json(); });
      const body = new URLSearchParams();
      body.set("username", user);
      body.set("password", pass);
      body.set("csrfToken", csrf.csrfToken);
      return fetch("/api/login", {method: "POST", headers: {"Content-Type": "application/x-www-form-urlencoded"}, body: body});
    }
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/assets/app.js":
                self._send(200, script.encode(), "text/javascript")
                return
            if path == "/api/auth/csrf":
                body = b'{"csrfToken":"open-csrf"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "open-csrf=open-csrf; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/app" or path == "/app/":
                self.server.seen = self.headers.get("Cookie", "")
                self._send(200, page.encode(), "text/html")
                return
            self.server.seen = self.headers.get("Cookie", "")
            self._send(200, b"OK", "text/plain")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            self.server.content_type = self.headers.get("Content-Type", "")
            self.server.login_cookie = self.headers.get("Cookie", "")
            fields = parse_qs(raw.decode("utf-8"))
            ok = (
                urlsplit(self.path).path == "/api/login"
                and fields.get("username") == ["ada"]
                and fields.get("password") == [PASSWORD]
                and fields.get("csrfToken") == ["open-csrf"]
                and "open-csrf" in self.server.login_cookie
            )
            if not ok:
                self.send_response(401)
                self.end_headers()
                return
            body = b'{"ok":"yes"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "app_session=ready; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.posted = b""
    server.seen = ""
    server.login_cookie = ""
    server.content_type = ""
    port = server.server_port
    try:
        found = detect_login_form(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}", "/app/", allow_loopback=True)
        assert found["login_path"] == "/api/login"
        assert found["username_field"] == "username"
        assert found["password_field"] == "password"
        assert found["extra_fields"]["formgate_content"] == "form"
        assert found["extra_fields"]["formgate_csrf_url"] == "/api/auth/csrf"
        assert found["extra_fields"]["formgate_csrf_field"] == "csrfToken"
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        app_id = data.save_app(
            {
                "name": "Shelf",
                "public_host": "shelf.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": found["login_path"],
                "username_field": found["username_field"],
                "password_field": found["password_field"],
                "csrf_field": "",
                "extra_fields": found["extra_fields"],
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="shelf.test")
        opened = client.get("/app/", base_url="http://shelf.test")
        assert opened.status_code == 200
        assert b"username=ada" in server.posted
        assert b"csrfToken=open-csrf" in server.posted
        assert server.content_type.startswith("application/x-www-form-urlencoded")
        assert "app_session=ready" in server.seen or "ready" in server.seen
    finally:
        server.shutdown()


def test_authjs_fields_are_read_from_the_application(tmp_path):
    providers = json.dumps(
        {"credentials": {"id": "credentials", "name": "Credentials", "type": "credentials"}}
    ).encode()
    page = b'<html><title>Shelf</title><script src="/assets/login.js"></script></html>'
    script = b'function send(values){return signIn("credentials", { email, password, redirect: false });}'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/api/auth/providers":
                self._send(200, providers, "application/json")
                return
            if path == "/assets/login.js":
                self._send(200, script, "text/javascript")
                return
            if path == "/api/auth/csrf":
                body = b'{"csrfToken":"shelf-csrf"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "authjs.csrf-token=shelf-csrf|hash; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.server.seen = self.headers.get("Cookie", "")
            self._send(200, page, "text/html")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.server.posted = raw
            fields = parse_qs(raw.decode("utf-8"))
            cookie = self.headers.get("Cookie", "")
            ok = (
                urlsplit(self.path).path == "/api/auth/callback/credentials"
                and fields.get("email") == ["ada"]
                and fields.get("password") == [PASSWORD]
                and fields.get("csrfToken") == ["shelf-csrf"]
                and "shelf-csrf" in cookie
            )
            body = b'{"url":"http://shelf.test/"}' if ok else b'{"url":"http://shelf.test/api/auth/signin?error=CredentialsSignin"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if ok:
                self.send_header("Set-Cookie", "authjs.session-token=shelf-session; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.posted = b""
    server.seen = ""
    port = server.server_port
    try:
        found = detect_login_form(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}", "/login", allow_loopback=True)
        assert found["app_kind"] == "authjs"
        assert found["username_field"] == "email"
        assert found["password_field"] == "password"
        assert found["login_path"] == "/api/auth/callback/credentials"
        assert found["extra_fields"]["formgate_login"] == "authjs"
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="", display_name="Ada", groups=[], ip="", user_agent="")
        app_id = data.save_app(
            {
                "name": "Shelf",
                "public_host": "shelf.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": found["login_path"],
                "username_field": found["username_field"],
                "password_field": found["password_field"],
                "csrf_field": "",
                "extra_fields": found["extra_fields"],
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "ada", PASSWORD)
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="shelf.test")
        opened = client.get("/", base_url="http://shelf.test")
        assert opened.status_code == 200
        assert b"email=ada" in server.posted
        assert "shelf-session" in server.seen
    finally:
        server.shutdown()


def test_app_password_opens_radicale_without_a_passkey(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self._echo()

        def do_PROPFIND(self):
            self._echo()

        def _echo(self):
            self.server.auth = self.headers.get("Authorization", "")
            body = b"OK"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = _serve(Handler)
    server.auth = ""
    port = server.server_port
    try:
        app = create_app(tmp_path, allow_loopback=True, testing=True, trust_proxy=False)
        data = app.extensions["store"]
        data.set_setting("oidc_issuer", "https://id.example")
        data.set_setting("oidc_client_id", "client")
        data.set_client_secret(SECRET)
        data.set_setting("admin_host", "admin.test")
        data.set_admin_subjects(["user-1"])
        session = data.create_session(subject="user-1", username="ada", email="ada@example", display_name="Ada", groups=[], ip="", user_agent="")
        app_id = data.save_app(
            {
                "name": "Kalender",
                "public_host": "cal.test",
                "upstream": f"http://127.0.0.1:{port}",
                "mode": "form",
                "enabled": True,
                "allowed_groups": [],
                "login_path": "/",
                "username_field": "username",
                "password_field": "password",
                "csrf_field": "",
                "extra_fields": {"formgate_login": "basic"},
                "success_cookie": "",
                "forward_host": "upstream",
                "tls_verify": False,
                "credential_mode": "shared",
            }
        )
        data.set_credential(app_id, "", "cal", "radicale-secret")
        client = app.test_client()
        client.set_cookie(SESSION_COOKIE, session["id"], domain="admin.test")
        created = client.post(
            f"/apps/{app_id}/devices",
            data={"csrf": session["csrf"], "label": "iPhone"},
            base_url="http://admin.test",
        )
        assert created.status_code == 200
        text = created.get_data(as_text=True)
        assert "nur jetzt angezeigt" in text
        secret = re.search(r"App-Passwort<br><code>([^<]+)</code>", text).group(1)
        assert secret not in "radicale-secret"
        assert "ada" in text
        phone = app.test_client()
        bad = phone.get(
            "/",
            base_url="http://cal.test",
            headers={"Authorization": "Basic " + base64.b64encode(b"ada:wrong-pass").decode()},
        )
        assert bad.status_code == 401
        assert "Basic" in bad.headers.get("WWW-Authenticate", "")
        assert server.auth == ""
        prop = phone.get(
            "/",
            base_url="http://cal.test",
            headers={"Authorization": "Basic " + base64.b64encode(f"ada:{secret}".encode()).decode()},
        )
        assert prop.status_code == 200
        assert server.auth == "Basic " + base64.b64encode(b"cal:radicale-secret").decode()
        assert secret not in server.auth
        browser = app.test_client()
        document = browser.get(
            "/",
            base_url="http://cal.test",
            headers={"Sec-Fetch-Dest": "document", "Accept": "text/html"},
        )
        assert document.status_code == 302
        assert "/_formgate/login" in document.headers["Location"]
        webview = browser.get("/", base_url="http://cal.test", headers={"Accept": "text/html"})
        assert webview.status_code == 302
        assert "/_formgate/app-login" in webview.headers["Location"]
        form = browser.get("/_formgate/app-login?next=/", base_url="http://cal.test")
        assert form.status_code == 200
        assert "App-Passwort" in form.get_data(as_text=True)
        opened = browser.post(
            "/_formgate/app-login",
            data={"username": "ada", "password": secret, "next": "/"},
            base_url="http://cal.test",
        )
        assert opened.status_code == 302
        server.auth = ""
        page = browser.get("/", base_url="http://cal.test", headers={"Accept": "text/html"})
        assert page.status_code == 200
        assert server.auth == "Basic " + base64.b64encode(b"cal:radicale-secret").decode()
        bare = app.test_client()
        challenge = bare.open("/", method="PROPFIND", base_url="http://cal.test")
        assert challenge.status_code == 401
        assert "Basic" in challenge.headers.get("WWW-Authenticate", "")
    finally:
        server.shutdown()


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.hits = 0
    server.cookies = []
    server.posted = ""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _upstream():
    return _serve(_Upstream)


def _oidc():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = _serve(_Oidc)
    jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    jwk.update({"kid": "k", "alg": "RS256", "use": "sig"})
    server.private = private
    server.jwk = jwk
    server.nonce = ""
    return server
