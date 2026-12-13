"""
TelePulse Community Analytics — Database-Free Configuration Module
Manages Telegram MTProto (API ID, API Hash, StringSession), Bot Token, and local JSON data/ directory paths.
No database connection strings (no PostgreSQL, Supabase, SQLite, MongoDB, or Firebase) are used.
"""

import os
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

_PYDEPS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".pydeps"))
if os.path.isdir(_PYDEPS_DIR) and _PYDEPS_DIR not in sys.path:
    sys.path.insert(0, _PYDEPS_DIR)


def _load_env_files() -> Dict[str, str]:
    """
    Loads .env files from standard project and Pterodactyl locations.
    Also populates any environment variables that were injected as empty strings ("") by the hosting panel.
    """
    parsed_values: Dict[str, str] = {}
    candidates = [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env")),
        os.path.abspath(".env"),
        "/home/container/.env",
        os.path.abspath(os.path.join(os.path.dirname(__file__), ".env")),
    ]

    try:
        from dotenv import load_dotenv

        for candidate in candidates:
            if os.path.exists(candidate):
                load_dotenv(candidate, override=False)
    except ImportError:
        pass

    for candidate in candidates:
        if os.path.exists(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        key, val = line.split("=", 1)
                        k = key.strip()
                        v = val.strip().strip('"').strip("'")
                        if k and k not in parsed_values and v:
                            parsed_values[k] = v
                        if k and not os.environ.get(k, "").strip().strip('"').strip("'") and v:
                            os.environ[k] = v
            except OSError:
                pass

    return parsed_values


_DOTENV_FALLBACKS = _load_env_files()


def _clean_env(key: str, default: str = "") -> str:
    raw = os.getenv(key, "")
    cleaned = str(raw).strip().strip('"').strip("'") if raw is not None else ""
    if not cleaned and key in _DOTENV_FALLBACKS:
        cleaned = _DOTENV_FALLBACKS[key]
    return cleaned if cleaned else default


class ConfigurationError(RuntimeError):
    """Raised when required Telegram API configuration is missing or invalid."""


def get_default_data_dir() -> str:
    """Returns the local JSON storage directory (<project_root>/data)."""
    custom_dir = _clean_env("TELEPULSE_DATA_DIR")
    if custom_dir:
        os.makedirs(custom_dir, exist_ok=True)
        return os.path.abspath(custom_dir)
    default_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
    os.makedirs(default_dir, exist_ok=True)
    return default_dir


@dataclass(frozen=True)
class AnalyticsConfig:
    api_id: int
    api_hash: str
    string_session: str
    bot_token: str
    owner_telegram_id: int
    data_dir: str = ""
    owner_username: str = "Bman_Dev"
    max_message_scan_limit: int = 3000
    enable_telegram_bot: bool = False
    extraction_subprocess_timeout_ms: int = 300000
    participant_page_size: int = 200
    message_page_size: int = 200
    max_floodwait_seconds: int = 300
    max_retries: int = 4


def validate_owner_id(raw_owner_id: Optional[str]) -> int:
    """
    Strictly validates OWNER_TELEGRAM_ID.
    Refuses to start if missing, placeholder, 0, negative, or non-integer.
    """
    if raw_owner_id is None or not str(raw_owner_id).strip().strip('"').strip("'"):
        raise ConfigurationError(
            "CRITICAL SECURITY ERROR: OWNER_TELEGRAM_ID is missing. "
            "Refusing to start without an explicit authorized owner Telegram User ID."
        )
    cleaned = str(raw_owner_id).strip().strip('"').strip("'")
    if not cleaned.isdigit():
        raise ConfigurationError(
            f"CRITICAL SECURITY ERROR: OWNER_TELEGRAM_ID must be a positive integer, got '{cleaned}'."
        )
    owner_id = int(cleaned)
    if owner_id <= 0:
        raise ConfigurationError(
            "CRITICAL SECURITY ERROR: OWNER_TELEGRAM_ID must be > 0. Fail-open mode is prohibited."
        )
    return owner_id


def _clean_credential_env(key: str) -> str:
    val = _clean_env(key)
    if val.startswith(f"{key}="):
        val = val[len(key) + 1 :].strip().strip('"').strip("'")
    # Credentials (API ID, API Hash, StringSession, Bot Token) never contain whitespace
    return "".join(val.split())


def inspect_mtproto_credentials() -> Dict[str, Any]:
    """
    Inspects whether TELEGRAM_API_ID, TELEGRAM_API_HASH, and TELEGRAM_STRING_SESSION are configured
    and valid without exposing any secret values in the returned dictionary.
    """
    api_id_raw = _clean_credential_env("TELEGRAM_API_ID")
    api_hash = _clean_credential_env("TELEGRAM_API_HASH")
    string_session = _clean_credential_env("TELEGRAM_STRING_SESSION")

    api_id_placeholders = {"", "0", "12345678", "your_telegram_api_id"}
    api_hash_placeholders = {"", "your_telegram_api_hash"}
    session_placeholders = {"", "your_telethon_string_session"}

    api_id_valid = (
        api_id_raw not in api_id_placeholders
        and api_id_raw.isdigit()
        and int(api_id_raw) > 0
    )
    api_hash_valid = (
        api_hash not in api_hash_placeholders
        and len(api_hash) >= 16
    )
    string_session_valid = (
        string_session not in session_placeholders
        and len(string_session) >= 16
    )

    missing_or_invalid: List[str] = []
    if not api_id_valid:
        missing_or_invalid.append(
            "TELEGRAM_API_ID (missing or set to placeholder '12345678')"
            if api_id_raw == "12345678"
            else "TELEGRAM_API_ID (missing or not a positive integer)"
        )
    if not api_hash_valid:
        missing_or_invalid.append("TELEGRAM_API_HASH (missing or set to placeholder)")
    if not string_session_valid:
        missing_or_invalid.append("TELEGRAM_STRING_SESSION (missing or set to placeholder)")

    configured = api_id_valid and api_hash_valid and string_session_valid
    if configured:
        safe_summary = "MTProto credentials configured (TELEGRAM_API_ID, TELEGRAM_API_HASH, TELEGRAM_STRING_SESSION present)"
    else:
        safe_summary = f"MTProto credentials incomplete — check: {', '.join(missing_or_invalid)}"

    return {
        "configured": configured,
        "api_id_valid": api_id_valid,
        "api_hash_valid": api_hash_valid,
        "string_session_valid": string_session_valid,
        "missing_or_invalid": missing_or_invalid,
        "safe_summary": safe_summary,
    }


def load_config(
    require_mtproto: bool = True,
    require_bot_token: bool = False,
    require_owner_id: bool = True,
) -> AnalyticsConfig:
    raw_owner = _clean_env("OWNER_TELEGRAM_ID")
    if require_owner_id:
        owner_id = validate_owner_id(raw_owner)
    else:
        try:
            owner_id = validate_owner_id(raw_owner)
        except ConfigurationError:
            owner_id = 6604732125

    owner_username = _clean_env("OWNER_TELEGRAM_USERNAME", "Bman_Dev").lstrip("@") or "Bman_Dev"

    api_id_raw = _clean_credential_env("TELEGRAM_API_ID")
    api_hash = _clean_credential_env("TELEGRAM_API_HASH")
    string_session = _clean_credential_env("TELEGRAM_STRING_SESSION")
    bot_token = _clean_credential_env("TELEGRAM_BOT_TOKEN")
    data_dir = get_default_data_dir()

    enable_bot_raw = _clean_env("ENABLE_TELEGRAM_BOT", "false").lower()
    enable_telegram_bot = enable_bot_raw in ("true", "1", "yes")

    timeout_raw = _clean_env("EXTRACTION_SUBPROCESS_TIMEOUT_MS", "300000")
    timeout_ms = int(timeout_raw) if timeout_raw.isdigit() and int(timeout_raw) > 0 else 300000

    if require_mtproto:
        cred_check = inspect_mtproto_credentials()
        if not cred_check["api_id_valid"]:
            raise ConfigurationError(
                "TELEGRAM_API_ID is missing, invalid, or still set to the example placeholder (12345678). "
                "Set your real numeric API ID from https://my.telegram.org."
            )
        if not cred_check["api_hash_valid"]:
            raise ConfigurationError(
                "TELEGRAM_API_HASH is missing or set to a placeholder value. "
                "Set your real 32-character API Hash from https://my.telegram.org."
            )
        if not cred_check["string_session_valid"]:
            raise ConfigurationError(
                "TELEGRAM_STRING_SESSION is missing or set to a placeholder value. "
                "Generate an authorized Telethon StringSession using telegram_analytics_bot/session_helper.py."
            )

    if require_bot_token or enable_telegram_bot:
        if ":" not in bot_token or bot_token == "your_botfather_token":
            raise ConfigurationError("TELEGRAM_BOT_TOKEN is missing or invalid.")

    max_scan_raw = _clean_env("MAX_MESSAGE_SCAN_LIMIT", "3000")
    max_scan = int(max_scan_raw) if max_scan_raw.isdigit() and int(max_scan_raw) > 0 else 3000

    return AnalyticsConfig(
        api_id=int(api_id_raw) if api_id_raw.isdigit() else 0,
        api_hash=api_hash,
        string_session=string_session,
        bot_token=bot_token,
        owner_telegram_id=owner_id,
        data_dir=data_dir,
        owner_username=owner_username,
        max_message_scan_limit=max_scan,
        enable_telegram_bot=enable_telegram_bot,
        extraction_subprocess_timeout_ms=timeout_ms,
    )
