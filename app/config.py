"""Paths and constants. Everything persistent lives under DATA_DIR (mount it as a volume)."""
import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("PATCHPILOT_DATA", "/data"))
DB_PATH = DATA_DIR / "patchpilot.db"
KEY_DIR = DATA_DIR / "keys"
SSH_KEY = KEY_DIR / "id_ed25519"
KNOWN_HOSTS = DATA_DIR / "known_hosts"
RUNNER_DIR = DATA_DIR / "runner"
SECRET_FILE = DATA_DIR / "secret.key"  # Fernet key for encrypting router passwords
SESSION_FILE = DATA_DIR / "session.key"

APP_DIR = Path(__file__).resolve().parent
ANSIBLE_DIR = APP_DIR / "ansible"

SERVICE_USER = os.environ.get("PATCHPILOT_SERVICE_USER", "patchpilot")
MT_SERVICE_USER = os.environ.get("PATCHPILOT_MT_USER", "patchpilot")


def ensure_dirs():
    for d in (DATA_DIR, KEY_DIR, RUNNER_DIR):
        d.mkdir(parents=True, exist_ok=True)
    KNOWN_HOSTS.touch(exist_ok=True)
