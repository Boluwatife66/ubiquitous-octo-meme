"""
TelePulse Community Analytics — Secret-Safe Structured Logging
Ensures API IDs, API hashes, bot tokens, session strings, and extraction passwords are never written to logs.
"""

import logging
import os
import re
from typing import Iterable, List

_BOT_TOKEN_RE = re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b")
_HEX_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SESSION_LIKE_RE = re.compile(r"\b1[A-Za-z0-9_-]{40,}=*\b")


def _collect_env_secrets(extra_secrets: Iterable[str] = ()) -> List[str]:
    candidates = [
        os.getenv("TELEGRAM_API_ID", "").strip().strip('"').strip("'"),
        os.getenv("TELEGRAM_API_HASH", "").strip().strip('"').strip("'"),
        os.getenv("TELEGRAM_STRING_SESSION", "").strip().strip('"').strip("'"),
        os.getenv("TELEGRAM_BOT_TOKEN", "").strip().strip('"').strip("'"),
        *extra_secrets,
    ]
    placeholders = {
        "",
        "12345678",
        "your_telegram_api_id",
        "your_telegram_api_hash",
        "your_telethon_string_session",
        "your_botfather_token",
    }
    return [s for s in candidates if s and s not in placeholders and len(s) >= 5]


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """
    Scrubs any configured Telegram API credentials, StringSession values, bot tokens,
    or provided secrets from a string so it is safe for logging and dashboard diagnostics.
    """
    if not text:
        return ""
    sanitized = str(text)
    for secret in _collect_env_secrets(extra_secrets):
        if secret in sanitized:
            sanitized = sanitized.replace(secret, "[REDACTED_SECRET]")
    sanitized = _BOT_TOKEN_RE.sub("[REDACTED_BOT_TOKEN]", sanitized)
    sanitized = _HEX_HASH_RE.sub("[REDACTED_API_HASH]", sanitized)
    sanitized = _SESSION_LIKE_RE.sub("[REDACTED_STRING_SESSION]", sanitized)
    return sanitized


class SecretRedactingFilter(logging.Filter):
    """Redacts sensitive environment values and token patterns from all log records."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._extra_secrets = [s for s in secrets if s and len(s) >= 5]

    def redact_text(self, text: str) -> str:
        return redact_secrets(text, self._extra_secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.redact_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    self.redact_text(str(a)) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: self.redact_text(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_logger(name: str = "telepulse") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S UTC",
    )
    handler.setFormatter(formatter)
    handler.addFilter(SecretRedactingFilter())
    logger.addHandler(handler)
    logger.propagate = False
    return logger
