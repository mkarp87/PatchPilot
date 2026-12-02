"""Admin password hashing, secret storage, and the app's SSH keypair."""
import hashlib
import hmac
import os
import secrets

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import db
from .config import SECRET_FILE, SESSION_FILE, SSH_KEY


# ---------- admin password (scrypt, stdlib) ----------
def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${h.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


def admin_exists() -> bool:
    return db.get_setting("admin_hash") is not None


# ---------- secrets ----------
def _read_or_create(path, factory):
    if not path.exists():
        path.write_bytes(factory())
        path.chmod(0o600)
    return path.read_bytes()


def session_secret() -> str:
    return _read_or_create(SESSION_FILE, lambda: secrets.token_hex(32).encode()).decode()


def _fernet():
    return Fernet(_read_or_create(SECRET_FILE, Fernet.generate_key))


def encrypt(s: str) -> str:
    return _fernet().encrypt(s.encode()).decode()


def decrypt(s: str) -> str:
    return _fernet().decrypt(s.encode()).decode()


# ---------- SSH keypair used for every enrolled Linux host ----------
def ensure_ssh_key():
    if SSH_KEY.exists():
        return
    key = Ed25519PrivateKey.generate()
    SSH_KEY.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    SSH_KEY.chmod(0o600)
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    SSH_KEY.with_suffix(".pub").write_bytes(pub + b" patchpilot\n")


def public_key() -> str:
    ensure_ssh_key()
    return SSH_KEY.with_suffix(".pub").read_text().strip()
