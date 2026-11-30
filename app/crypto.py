import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32


class VaultError(Exception):
    pass


def load_or_create_key(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = path.read_bytes()
        if len(key) != KEY_BYTES:
            raise VaultError("vault.key hat die falsche Länge. Die Datei wird nicht ersetzt.")
        return key
    key = os.urandom(KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def encrypt(key: bytes, plaintext: bytes, purpose: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, purpose)


def decrypt(key: bytes, blob: bytes, purpose: bytes) -> bytes:
    if len(blob) < 13:
        raise VaultError("Tresor-Eintrag ist beschädigt.")
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], purpose)
    except InvalidTag as exc:
        raise VaultError("Tresor-Eintrag lässt sich nicht lesen.") from exc
