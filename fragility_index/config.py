"""Project-wide settings: where files live, and secrets loaded from .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = DATA_DIR / "logs"
DB_PATH = DATA_DIR / "fragility.db"

# Read KEY=value lines from .env into environment variables. Values already set
# in the real environment win, so a key can also be supplied without the file.
load_dotenv(PROJECT_ROOT / ".env")


def get_secret(name: str) -> str | None:
    """Return a secret such as an API key, or None if it isn't set (or is blank)."""
    value = os.environ.get(name, "").strip()
    return value or None


def get_setting(name: str, default: str) -> str:
    """Return a non-secret setting from .env / the environment, or the default."""
    value = os.environ.get(name, "").strip()
    return value or default


def get_float_setting(name: str, default: float) -> float:
    """Like get_setting, for numbers. A value that isn't a number falls back to the default."""
    try:
        return float(get_setting(name, str(default)))
    except ValueError:
        return default
