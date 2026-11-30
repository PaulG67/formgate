import ipaddress
import socket
import threading
import time
from urllib.parse import urlsplit

from flask import current_app, request

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

# Client headers that must not reach the upstream. The proxy sets its own.
STRIP_REQUEST = HOP_BY_HOP | {
    "cookie",
    "host",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-uri",
    "x-forwarded-method",
    "x-real-ip",
    "x-original-url",
    "x-original-method",
}

STRIP_RESPONSE = HOP_BY_HOP | {
    "set-cookie",
    "set-cookie2",
    "server",
    "x-powered-by",
}

SESSION_COOKIE = "formgate_session"
TXN_COOKIE = "formgate_oidc"
METADATA_HOSTS = {"metadata.google.internal"}


class Limiter:
    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        if current_app.config.get("TESTING") and not current_app.config.get("RATE_LIMIT_ON"):
            return True
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 5000:
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < window}
            bucket = [t for t in self._hits.get(key, []) if now - t < window]
            if len(bucket) >= limit:
                self._hits[key] = bucket
                return False
            bucket.append(now)
            self._hits[key] = bucket
            return True


def trust_proxy() -> bool:
    return bool(current_app.config.get("TRUST_PROXY"))


def client_ip() -> str:
    remote = (request.remote_addr or "")[:64]
    if not trust_proxy():
        return remote
    forwarded = request.headers.get("X-Forwarded-For", "")
    if not forwarded:
        return remote
    first = forwarded.split(",")[0].strip()[:64]
    return first or remote


def external_scheme() -> str:
    if trust_proxy():
        proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        if proto in ("https", "http"):
            return proto
    return "https" if request.is_secure else "http"


def cookie_secure() -> bool:
    mode = str(current_app.config.get("COOKIE_SECURE", "auto"))
    if mode == "1":
        return True
    if mode == "0":
        return False
    return external_scheme() == "https"


def safe_next(value: str | None) -> str:
    if not value:
        return "/"
    value = value.strip()
    if len(value) > 2048:
        return "/"
    if not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return "/"
    if any(ch in value for ch in ("\\", "\r", "\n", "\x00")):
        return "/"
    return value


def normalize_host(value: str) -> str:
    host = (value or "").strip().lower()
    if host.startswith("[") and "]" in host:
        return host
    if host.endswith(":80") or host.endswith(":443"):
        host = host.rsplit(":", 1)[0]
    return host


def cookie_domain_for_host(host: str, portal_hosts: list[str], configured: str = "") -> str | None:
    name = _without_listen_port(normalize_host(host))
    best = ""
    for raw in portal_hosts:
        base = _without_listen_port(normalize_host(raw))
        if not base or ":" in base:
            continue
        if name == base or name.endswith("." + base):
            if len(base) > len(best):
                best = base
    if best:
        return "." + best
    text = (configured or "").strip()
    return text or None


def same_host(left: str, right: str) -> bool:
    a = normalize_host(left)
    b = normalize_host(right)
    if a == b:
        return True
    return _without_listen_port(a) == _without_listen_port(b)


def _without_listen_port(host: str) -> str:
    port = "8795"
    try:
        from flask import current_app

        port = str(current_app.config.get("PORT") or port)
    except RuntimeError:
        pass
    if host.count(":") != 1:
        return host
    name, _, found = host.partition(":")
    if found == port:
        return name
    return host


def valid_public_host(value: str) -> bool:
    host = (value or "").strip().lower()
    if not host or any(ch in host for ch in " /\\\r\n\x00@") or host.count(":") > 1:
        return False
    name, sep, port = host.partition(":")
    if sep:
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return False
    if not name or len(name) > 253:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    if name.startswith(".") or name.endswith(".") or ".." in name:
        return False
    labels = name.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def valid_upstream(url: str) -> bool:
    parts = urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    if parts.username or parts.password:
        return False
    if parts.hostname in (".", ".."):
        return False
    return True


def host_is_safe(hostname: str, *, allow_loopback: bool) -> bool:
    name = (hostname or "").strip().lower().rstrip(".")
    if not name or name in METADATA_HOSTS or name == "localhost":
        return False
    literal = None
    try:
        literal = ipaddress.ip_address(name)
    except ValueError:
        literal = None
    if literal is not None:
        addresses = [literal]
    else:
        try:
            infos = socket.getaddrinfo(name, None)
        except socket.gaierror:
            return False
        addresses = []
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                return False
        if not addresses:
            return False
    for ip in addresses:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
            return False
        if str(ip) == "169.254.169.254":
            return False
        if ip.is_loopback and not allow_loopback:
            return False
    return True


def apply_admin_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'none'; frame-ancestors 'none'; base-uri 'self'; "
        "form-action 'self'; object-src 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    if external_scheme() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=15552000"
    return response
