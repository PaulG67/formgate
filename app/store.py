import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.crypto import decrypt, encrypt

PURPOSE_SECRET = b"formgate-oidc-secret"
PURPOSE_USER = b"formgate-username"
PURPOSE_PASS = b"formgate-password"
PURPOSE_JAR = b"formgate-cookiejar"
PURPOSE_ID = b"formgate-id-token"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def stamp(moment: datetime | None = None) -> str:
    return (moment or utcnow()).isoformat()


def parse_stamp(value: str) -> datetime:
    return datetime.fromisoformat(value)


class Store:
    def __init__(self, db_path: Path, key: bytes):
        self.db_path = db_path
        self.key = key
        self.lock = threading.RLock()
        self.cx = sqlite3.connect(db_path, timeout=15, check_same_thread=False)
        self.cx.row_factory = sqlite3.Row
        with self.lock:
            self.cx.execute("PRAGMA journal_mode=WAL")
            self.cx.execute("PRAGMA foreign_keys=ON")
            self.cx.executescript(SCHEMA)
            self.cx.commit()

    def close(self):
        self.cx.close()

    def get_setting(self, key: str, default: str = "") -> str:
        with self.lock:
            row = self.cx.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str):
        with self.lock:
            self.cx.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self.cx.commit()

    def oidc_ready(self) -> bool:
        return bool(self.get_setting("oidc_issuer") and self.get_setting("oidc_client_id") and self.get_setting("admin_host"))

    def client_secret(self) -> str:
        blob = self.get_setting("oidc_client_secret")
        if not blob:
            return ""
        raw = bytes.fromhex(blob)
        return decrypt(self.key, raw, PURPOSE_SECRET).decode("utf-8")

    def set_client_secret(self, secret: str):
        blob = encrypt(self.key, secret.encode("utf-8"), PURPOSE_SECRET)
        self.set_setting("oidc_client_secret", blob.hex())

    def session_hours(self) -> int:
        try:
            hours = int(self.get_setting("session_hours", "12"))
        except ValueError:
            hours = 12
        return min(168, max(1, hours))

    def admin_groups(self) -> list[str]:
        return _split_groups(self.get_setting("admin_groups"))

    def admin_subjects(self) -> list[str]:
        try:
            data = json.loads(self.get_setting("admin_subjects", "[]"))
        except json.JSONDecodeError:
            return []
        return [str(item) for item in data] if isinstance(data, list) else []

    def set_admin_subjects(self, subjects: list[str]):
        self.set_setting("admin_subjects", json.dumps(subjects))

    def claim_first_admin(self, subject: str) -> None:
        with self.lock:
            raw = self.get_setting("admin_subjects", "[]")
            try:
                current = json.loads(raw)
            except json.JSONDecodeError:
                current = []
            if current:
                return
            self.cx.execute(
                "INSERT INTO settings(key, value) VALUES('admin_subjects', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (json.dumps([subject]),),
            )
            self.cx.commit()

    def list_apps(self) -> list[dict]:
        with self.lock:
            rows = self.cx.execute("SELECT * FROM apps ORDER BY name COLLATE NOCASE").fetchall()
        return [_app(row) for row in rows]

    def app_by_id(self, app_id: int) -> dict | None:
        with self.lock:
            row = self.cx.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
        return _app(row) if row else None

    def app_by_host(self, host: str) -> dict | None:
        from app.security import normalize_host

        wanted = normalize_host(host)
        for item in self.list_apps():
            if normalize_host(item["public_host"]) == wanted:
                return item
        return None

    def save_app(self, fields: dict, app_id: int | None = None) -> int:
        now = stamp()
        payload = (
            fields["name"],
            fields["public_host"],
            fields["upstream"],
            fields["mode"],
            1 if fields["enabled"] else 0,
            json.dumps(fields["allowed_groups"]),
            fields["login_path"],
            fields["username_field"],
            fields["password_field"],
            fields["csrf_field"],
            json.dumps(fields["extra_fields"]),
            fields["success_cookie"],
            fields["forward_host"],
            1 if fields["tls_verify"] else 0,
            fields["credential_mode"],
            now,
        )
        with self.lock:
            if app_id is None:
                cur = self.cx.execute(
                    """INSERT INTO apps (
                        name, public_host, upstream, mode, enabled, allowed_groups,
                        login_path, username_field, password_field, csrf_field, extra_fields,
                        success_cookie, forward_host, tls_verify, credential_mode, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    payload[:15] + (now, now),
                )
                app_id = int(cur.lastrowid)
            else:
                self.cx.execute(
                    """UPDATE apps SET
                        name=?, public_host=?, upstream=?, mode=?, enabled=?, allowed_groups=?,
                        login_path=?, username_field=?, password_field=?, csrf_field=?, extra_fields=?,
                        success_cookie=?, forward_host=?, tls_verify=?, credential_mode=?, updated_at=?
                      WHERE id=?""",
                    payload + (app_id,),
                )
            self.cx.commit()
        return app_id

    def delete_app(self, app_id: int):
        with self.lock:
            self.cx.execute("DELETE FROM apps WHERE id = ?", (app_id,))
            self.cx.commit()

    def set_credential(self, app_id: int, subject: str, username: str, password: str | None):
        with self.lock:
            row = self.cx.execute(
                "SELECT password_blob FROM credentials WHERE app_id = ? AND subject = ?",
                (app_id, subject),
            ).fetchone()
            if password is None:
                if not row:
                    return
                password_blob = row["password_blob"]
            else:
                password_blob = encrypt(self.key, password.encode("utf-8"), PURPOSE_PASS)
            username_blob = encrypt(self.key, username.encode("utf-8"), PURPOSE_USER)
            self.cx.execute(
                """INSERT INTO credentials(app_id, subject, username_blob, password_blob, updated_at)
                   VALUES(?, ?, ?, ?, ?)
                   ON CONFLICT(app_id, subject) DO UPDATE SET
                     username_blob=excluded.username_blob,
                     password_blob=excluded.password_blob,
                     updated_at=excluded.updated_at""",
                (app_id, subject, username_blob, password_blob, stamp()),
            )
            self.cx.commit()

    def credential(self, app_id: int, subject: str) -> dict | None:
        with self.lock:
            row = self.cx.execute(
                "SELECT username_blob, password_blob, updated_at FROM credentials WHERE app_id = ? AND subject = ?",
                (app_id, subject),
            ).fetchone()
        if not row:
            return None
        return {
            "username": decrypt(self.key, row["username_blob"], PURPOSE_USER).decode("utf-8"),
            "password": decrypt(self.key, row["password_blob"], PURPOSE_PASS).decode("utf-8"),
            "updated_at": row["updated_at"],
        }

    def has_credential(self, app_id: int, subject: str) -> bool:
        with self.lock:
            row = self.cx.execute(
                "SELECT 1 FROM credentials WHERE app_id = ? AND subject = ?",
                (app_id, subject),
            ).fetchone()
        return row is not None

    def get_jar(self, app_id: int, subject: str) -> tuple[list, str]:
        with self.lock:
            row = self.cx.execute(
                "SELECT blob, updated_at FROM jars WHERE app_id = ? AND subject = ?",
                (app_id, subject),
            ).fetchone()
        if not row:
            return [], ""
        data = json.loads(decrypt(self.key, row["blob"], PURPOSE_JAR).decode("utf-8"))
        return data if isinstance(data, list) else [], row["updated_at"]

    def set_jar(self, app_id: int, subject: str, cookies: list):
        blob = encrypt(self.key, json.dumps(cookies).encode("utf-8"), PURPOSE_JAR)
        with self.lock:
            self.cx.execute(
                """INSERT INTO jars(app_id, subject, blob, updated_at) VALUES(?, ?, ?, ?)
                   ON CONFLICT(app_id, subject) DO UPDATE SET blob=excluded.blob, updated_at=excluded.updated_at""",
                (app_id, subject, blob, stamp()),
            )
            self.cx.commit()

    def create_txn(self, *, state: str, nonce: str, verifier: str, next_path: str, host: str, redirect_uri: str) -> str:
        txn_id = secrets.token_urlsafe(32)
        expires = stamp(utcnow() + timedelta(minutes=10))
        with self.lock:
            self.cx.execute("DELETE FROM oidc_txns WHERE expires_at < ?", (stamp(),))
            self.cx.execute(
                """INSERT INTO oidc_txns(id, state, nonce, verifier, next_path, host, redirect_uri, expires_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
                (txn_id, state, nonce, verifier, next_path, host, redirect_uri, expires),
            )
            self.cx.commit()
        return txn_id

    def pop_txn(self, txn_id: str) -> dict | None:
        with self.lock:
            row = self.cx.execute("SELECT * FROM oidc_txns WHERE id = ?", (txn_id,)).fetchone()
            if row:
                self.cx.execute("DELETE FROM oidc_txns WHERE id = ?", (txn_id,))
                self.cx.commit()
        if not row:
            return None
        if row["expires_at"] < stamp():
            return None
        return dict(row)

    def create_session(self, *, subject: str, username: str, email: str, display_name: str, groups: list[str], ip: str, user_agent: str, id_token: str = "") -> dict:
        session_id = secrets.token_urlsafe(32)
        created = utcnow()
        expires = stamp(created + timedelta(days=7))
        csrf = secrets.token_urlsafe(32)
        token_blob = encrypt(self.key, id_token.encode("utf-8"), PURPOSE_ID) if id_token else b""
        with self.lock:
            self.cx.execute(
                """INSERT INTO sessions(
                    id, subject, username, email, display_name, groups_json, csrf,
                    created_at, last_seen, expires_at, ip, user_agent, id_token_blob
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    subject,
                    username[:120],
                    email[:200],
                    display_name[:120],
                    json.dumps(groups),
                    csrf,
                    stamp(created),
                    stamp(created),
                    expires,
                    ip[:64],
                    user_agent[:200],
                    token_blob,
                ),
            )
            self.cx.commit()
        return self.get_session(session_id)

    def id_token(self, session_id: str) -> str:
        with self.lock:
            row = self.cx.execute("SELECT id_token_blob FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not row or not row["id_token_blob"]:
            return ""
        try:
            return decrypt(self.key, row["id_token_blob"], PURPOSE_ID).decode("utf-8")
        except Exception:
            return ""

    def get_session(self, session_id: str) -> dict | None:
        if not session_id:
            return None
        with self.lock:
            row = self.cx.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                return None
            now = stamp()
            if row["expires_at"] < now:
                self.cx.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
                self.cx.commit()
                return None
            seen = parse_stamp(row["last_seen"])
            if utcnow() - seen > timedelta(hours=self.session_hours()):
                self.cx.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
                self.cx.commit()
                return None
            if utcnow() - seen > timedelta(seconds=60):
                self.cx.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, session_id))
                self.cx.commit()
                row = self.cx.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return _session(row)

    def delete_session(self, session_id: str):
        with self.lock:
            self.cx.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
            self.cx.commit()

    def list_sessions(self) -> list[dict]:
        idle = timedelta(hours=self.session_hours())
        now = utcnow()
        with self.lock:
            rows = self.cx.execute("SELECT * FROM sessions ORDER BY last_seen DESC").fetchall()
        alive = []
        for row in rows:
            if parse_stamp(row["expires_at"]) < now:
                continue
            if now - parse_stamp(row["last_seen"]) > idle:
                continue
            alive.append(_session(row))
        return alive

    def audit(self, action: str, *, subject: str = "", ip: str = "", app_id: int | None = None, detail: str = ""):
        with self.lock:
            self.cx.execute(
                "INSERT INTO audit(at, subject, ip, app_id, action, detail) VALUES(?, ?, ?, ?, ?, ?)",
                (stamp(), subject[:120], ip[:64], app_id, action, detail[:300]),
            )
            self.cx.commit()

    def create_app_password(
        self,
        *,
        app_id: int,
        subject: str,
        username: str,
        email: str,
        display_name: str,
        groups: list[str],
        label: str,
    ) -> str:
        secret = secrets.token_urlsafe(18)
        created = stamp()
        with self.lock:
            count = self.cx.execute(
                "SELECT COUNT(*) AS n FROM app_passwords WHERE app_id = ? AND subject = ?",
                (app_id, subject),
            ).fetchone()["n"]
            if count >= 10:
                raise ValueError("Höchstens 10 App-Passwörter pro Anwendung.")
            self.cx.execute(
                """INSERT INTO app_passwords(
                    app_id, subject, username, email, display_name, groups_json, label, secret_hash, created_at, last_used
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, '')""",
                (
                    app_id,
                    subject[:120],
                    username[:120],
                    email[:200],
                    display_name[:120],
                    json.dumps(groups),
                    label[:40],
                    token_hash(secret),
                    created,
                ),
            )
            self.cx.commit()
        return secret

    def list_app_passwords(self, app_id: int, subject: str) -> list[dict]:
        with self.lock:
            rows = self.cx.execute(
                """SELECT id, label, username, created_at, last_used
                   FROM app_passwords WHERE app_id = ? AND subject = ? ORDER BY id DESC""",
                (app_id, subject),
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_app_password(self, app_id: int, password_id: int, subject: str) -> bool:
        with self.lock:
            cur = self.cx.execute(
                "DELETE FROM app_passwords WHERE id = ? AND app_id = ? AND subject = ?",
                (password_id, app_id, subject),
            )
            self.cx.commit()
            return cur.rowcount > 0

    def authenticate_app_password(self, app_id: int, username: str, password: str) -> dict | None:
        wanted = (username or "").strip().casefold()
        if not wanted or not password or len(password) > 200:
            return None
        with self.lock:
            rows = self.cx.execute(
                "SELECT * FROM app_passwords WHERE app_id = ?",
                (app_id,),
            ).fetchall()
            found = None
            for row in rows:
                names = {(row["username"] or "").casefold(), (row["email"] or "").casefold()}
                names.discard("")
                name_ok = wanted in names
                secret_ok = token_matches(password, row["secret_hash"])
                if name_ok and secret_ok and found is None:
                    found = row
            if found is None:
                return None
            self.cx.execute(
                "UPDATE app_passwords SET last_used = ? WHERE id = ?",
                (stamp(), found["id"]),
            )
            self.cx.commit()
        try:
            groups = json.loads(found["groups_json"] or "[]")
        except json.JSONDecodeError:
            groups = []
        return {
            "id": "",
            "subject": found["subject"],
            "username": found["username"],
            "email": found["email"],
            "display_name": found["display_name"],
            "groups": groups,
            "csrf": "",
        }

    def list_audit(self, limit: int = 200) -> list[dict]:
        with self.lock:
            rows = self.cx.execute(
                """SELECT audit.*, apps.name AS app_name
                   FROM audit LEFT JOIN apps ON apps.id = audit.app_id
                   ORDER BY audit.id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_matches(token: str, hashed: str) -> bool:
    if not token or not hashed:
        return False
    return hmac.compare_digest(token_hash(token), hashed)


def _split_groups(value: str) -> list[str]:
    groups = []
    for part in (value or "").replace("\n", ",").split(","):
        item = part.strip()
        if item and item not in groups and len(item) <= 80:
            groups.append(item)
    return groups


def _app(row: sqlite3.Row) -> dict:
    item = dict(row)
    item["allowed_groups"] = json.loads(item["allowed_groups"] or "[]")
    item["extra_fields"] = json.loads(item["extra_fields"] or "{}")
    item["enabled"] = bool(item["enabled"])
    item["tls_verify"] = bool(item["tls_verify"])
    return item


def _session(row: sqlite3.Row) -> dict:
    item = dict(row)
    item.pop("id_token_blob", None)
    try:
        item["groups"] = json.loads(item["groups_json"] or "[]")
    except json.JSONDecodeError:
        item["groups"] = []
    return item


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS apps (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    public_host TEXT NOT NULL UNIQUE,
    upstream TEXT NOT NULL,
    mode TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_groups TEXT NOT NULL DEFAULT '[]',
    login_path TEXT NOT NULL DEFAULT '/login',
    username_field TEXT NOT NULL DEFAULT 'username',
    password_field TEXT NOT NULL DEFAULT 'password',
    csrf_field TEXT NOT NULL DEFAULT '',
    extra_fields TEXT NOT NULL DEFAULT '{}',
    success_cookie TEXT NOT NULL DEFAULT '',
    forward_host TEXT NOT NULL DEFAULT 'upstream',
    tls_verify INTEGER NOT NULL DEFAULT 1,
    credential_mode TEXT NOT NULL DEFAULT 'shared',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
    app_id INTEGER NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    username_blob BLOB NOT NULL,
    password_blob BLOB NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (app_id, subject),
    FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS jars (
    app_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    blob BLOB NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (app_id, subject),
    FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    groups_json TEXT NOT NULL DEFAULT '[]',
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    id_token_blob BLOB
);
CREATE TABLE IF NOT EXISTS app_passwords (
    id INTEGER PRIMARY KEY,
    app_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    groups_json TEXT NOT NULL DEFAULT '[]',
    label TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS oidc_txns (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    next_path TEXT NOT NULL,
    host TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    app_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""
