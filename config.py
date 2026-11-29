
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")


def required_env(name):
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing environment variable: {name}")
    return value


def load_key(name):
    key = bytes.fromhex(required_env(name))
    if len(key) != 32:
        raise RuntimeError(f"{name} must be 32 bytes")
    return key


class Config:
    SECRET_KEY = load_key("SECRET_KEY")
    MASTER_KEY = load_key("MASTER_KEY")
    AUDIT_KEY = load_key("AUDIT_KEY")

    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_NAME = required_env("DB_NAME")
    DB_USER = required_env("DB_USER")
    DB_PASSWORD = required_env("DB_PASSWORD")

    DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

    STORAGE_DIR = BASE_DIR / "encrypted_storage"

    MAX_CONTENT_LENGTH = (
        int(os.getenv("MAX_FILE_SIZE_MB", "10"))
        * 1024 * 1024
    )

    SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = (
        os.getenv("COOKIE_SECURE", "0") == "1"
    )

    WTF_CSRF_ENABLED = True


Config.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
