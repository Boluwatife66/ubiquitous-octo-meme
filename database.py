"""
TelePulse Community Analytics — Database-Free Local JSON Storage Engine
Stores all application data in local JSON files inside `data/`:
  - `data/extractions.json`: Extraction history and deduplicated member activity records
  - `data/settings.json`: Essential authorized application settings

No database (no PostgreSQL, Supabase, Firebase, MongoDB, or SQLite) is used.
Implements:
  - Cross-platform exclusive file locking (`data/.storage.lock`) to prevent simultaneous
    extraction jobs from corrupting JSON files.
  - Atomic file writes (`.tmp` write + `os.fsync` + `os.replace`) so interrupted writes
    never destroy existing data.
  - Safe JSON reading with automatic corruption recovery.
"""

import json
import os
import shutil
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional, Tuple

_PYDEPS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".pydeps"))
if os.path.isdir(_PYDEPS_DIR) and _PYDEPS_DIR not in sys.path:
    sys.path.insert(0, _PYDEPS_DIR)

from activity_tracker import MemberActivityRecord, merge_member_records
from logger import configure_logger

logger = configure_logger("telepulse.json_storage")

try:
    import fcntl  # type: ignore
except ImportError:
    fcntl = None  # type: ignore

try:
    import msvcrt  # type: ignore
except ImportError:
    msvcrt = None  # type: ignore


def get_default_data_dir() -> str:
    """Returns the canonical `data/` directory at the project root."""
    env_dir = os.getenv("TELEPULSE_DATA_DIR", "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return os.path.abspath(env_dir)
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
    os.makedirs(base_dir, exist_ok=True)
    return base_dir


class LocalJsonStorage:
    """
    Database-free local JSON storage manager using `data/extractions.json` and `data/settings.json`
    with exclusive file locking and atomic file writes.
    """

    def __init__(self, data_dir: Optional[str] = None) -> None:
        self._temp_dir_obj: Optional[tempfile.TemporaryDirectory] = None
        raw_arg = (data_dir or "").strip()

        # In unit tests, an isolated temporary directory is created when ":memory:" or "temp" is passed
        if raw_arg in (":memory:", "memory", "temp"):
            self._temp_dir_obj = tempfile.TemporaryDirectory(prefix="telepulse_json_test_")
            resolved_dir = self._temp_dir_obj.name
        elif raw_arg:
            resolved_dir = os.path.abspath(raw_arg)
        else:
            resolved_dir = get_default_data_dir()

        os.makedirs(resolved_dir, exist_ok=True)
        self.data_dir = resolved_dir
        self.extractions_file = os.path.join(self.data_dir, "extractions.json")
        self.settings_file = os.path.join(self.data_dir, "settings.json")
        self.lock_file = os.path.join(self.data_dir, ".storage.lock")

        self.init_storage()

    @contextmanager
    def _file_lock(self, timeout_seconds: float = 15.0) -> Generator[None, None, None]:
        """
        Acquires an exclusive cross-platform file lock on `data/.storage.lock`
        to prevent concurrent extraction jobs from corrupting JSON files.
        """
        os.makedirs(self.data_dir, exist_ok=True)
        deadline = time.monotonic() + timeout_seconds
        lock_fd: Optional[int] = None

        while True:
            try:
                lock_fd = os.open(self.lock_file, os.O_CREAT | os.O_RDWR, 0o600)
                if fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                elif msvcrt is not None:
                    msvcrt.locking(lock_fd, msvcrt.LK_NBLCK, 1)
                break
            except (OSError, IOError):
                if lock_fd is not None:
                    try:
                        os.close(lock_fd)
                    except OSError:
                        pass
                    lock_fd = None
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out waiting {timeout_seconds}s for exclusive JSON lock on {self.lock_file}"
                    )
                time.sleep(0.03)

        try:
            yield
        finally:
            if lock_fd is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        try:
                            os.lseek(lock_fd, 0, os.SEEK_SET)
                            msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
                        except OSError:
                            pass
                finally:
                    try:
                        os.close(lock_fd)
                    except OSError:
                        pass

    def _atomic_write_json(self, target_path: str, payload: Dict[str, Any]) -> None:
        """
        Writes JSON data atomically using a temporary file in the same directory,
        flushes and fsyncs to disk, then performs an atomic `os.replace()`.
        Interrupted writes never corrupt or truncate the existing target JSON file.
        """
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        base_name = os.path.basename(target_path)
        tmp_path = os.path.join(
            self.data_dir,
            f".{base_name}.{os.getpid()}.{uuid.uuid4().hex}.tmp",
        )
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(serialized)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, target_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def _safe_read_json(self, target_path: str, default_factory: Any) -> Dict[str, Any]:
        """
        Safely reads and parses a JSON file. If the file does not exist or is empty/corrupted,
        backs up any corrupted file and initializes a clean default structure.
        """
        if not os.path.exists(target_path):
            default_data = default_factory()
            self._atomic_write_json(target_path, default_data)
            return default_data

        try:
            with open(target_path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            if not raw:
                default_data = default_factory()
                self._atomic_write_json(target_path, default_data)
                return default_data
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("Root JSON element must be an object")
            return parsed
        except Exception as exc:
            backup_path = f"{target_path}.corrupt.{int(time.time())}.bak"
            logger.warning(
                "Corrupted JSON detected at %s (%s). Backing up to %s and reinitializing.",
                target_path,
                exc,
                backup_path,
            )
            try:
                shutil.copy2(target_path, backup_path)
            except OSError:
                pass
            default_data = default_factory()
            self._atomic_write_json(target_path, default_data)
            return default_data

    @staticmethod
    def _default_extractions_doc() -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "storage_engine": "LOCAL_JSON_NO_DATABASE",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "next_job_id": 1,
            "jobs": [],
        }

    @staticmethod
    def _default_settings_doc() -> Dict[str, Any]:
        owner_uname = os.getenv("OWNER_TELEGRAM_USERNAME", "Bman_Dev").strip().lstrip("@") or "Bman_Dev"
        return {
            "schema_version": 1,
            "storage_engine": "LOCAL_JSON_NO_DATABASE",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "owner_username": f"@{owner_uname}",
            "max_message_scan_limit": int(os.getenv("MAX_MESSAGE_SCAN_LIMIT", "3000") or "3000"),
            "authorized_users": [],
        }

    def init_storage(self) -> None:
        """Ensures `data/extractions.json` and `data/settings.json` exist and are valid JSON."""
        with self._file_lock():
            self._safe_read_json(self.extractions_file, self._default_extractions_doc)
            self._safe_read_json(self.settings_file, self._default_settings_doc)

    def get_settings(self) -> Dict[str, Any]:
        with self._file_lock():
            return self._safe_read_json(self.settings_file, self._default_settings_doc)

    def save_extraction_job(
        self,
        owner_id: int,
        metadata: Dict[str, Any],
        records: List[MemberActivityRecord],
        job_status: Optional[str] = None,
    ) -> int:
        """
        Saves an extraction job and deduplicated member records to `data/extractions.json`
        using exclusive file locking and atomic file replacement.
        """
        now = datetime.now(timezone.utc)
        extracted_at = str(metadata.get("extracted_at") or now.isoformat())
        effective_status = str(job_status or metadata.get("job_status") or "COMPLETED")

        # Deduplicate and merge records by real 64-bit Telegram user_id before persistence
        deduped_map: Dict[int, MemberActivityRecord] = {}
        for rec in records:
            uid = int(rec.user_id)
            if uid in deduped_map:
                deduped_map[uid] = merge_member_records(deduped_map[uid], rec)
            else:
                deduped_map[uid] = rec
        deduped_records = list(deduped_map.values())
        deduped_records.sort(key=lambda r: (-int(r.total_messages_observed), int(r.user_id)))

        handle = str(metadata.get("handle") or "")
        group_link = str(
            metadata.get("group_link") or (f"https://t.me/{handle.lstrip('@')}" if handle else "")
        )
        entity_type = str(metadata.get("entity_type") or "SUPERGROUP")
        data_mode = str(metadata.get("data_mode") or "REAL_TELEGRAM_EXTRACTION")
        joined_flag = bool(metadata.get("joined_target_group", False))
        non_member_confirmed = bool(metadata.get("non_member_access_confirmed", not joined_flag))
        dir_status = str(
            metadata.get("participant_directory_status")
            or metadata.get("directory_status")
            or "UNKNOWN"
        )
        dir_error = (
            metadata.get("directory_api_restriction")
            or metadata.get("directory_api_error")
            or metadata.get("directory_error")
        )
        hist_status = str(
            metadata.get("message_history_status")
            or metadata.get("history_status")
            or "UNKNOWN"
        )
        hist_error = (
            metadata.get("history_api_restriction")
            or metadata.get("history_api_error")
            or metadata.get("history_error")
        )
        dir_count = int(metadata.get("directory_participants_retrieved", 0))
        msgs_scanned = int(metadata.get("messages_scanned", 0))
        unique_authors = int(
            metadata.get(
                "unique_message_authors_observed",
                sum(1 for r in deduped_records if r.total_messages_observed > 0),
            )
        )
        completeness = str(metadata.get("completeness_classification") or "")
        reported_count = str(
            metadata.get("reported_member_count")
            or metadata.get("reported_total_members")
            or "Not reported"
        )
        mtproto_cfg = bool(metadata.get("mtproto_configured", False))
        diag_notice = str(metadata.get("diagnostic_notice") or "")
        is_synthetic = data_mode == "SYNTHETIC_TEST_SANDBOX"

        with self._file_lock():
            doc = self._safe_read_json(self.extractions_file, self._default_extractions_doc)
            jobs_list: List[Dict[str, Any]] = doc.get("jobs", [])
            if not isinstance(jobs_list, list):
                jobs_list = []

            next_id = int(doc.get("next_job_id") or (len(jobs_list) + 1))
            if jobs_list:
                max_existing = max(int(j.get("metadata", {}).get("job_id", 0)) for j in jobs_list)
                if next_id <= max_existing:
                    next_id = max_existing + 1

            job_id = next_id
            raw_group_id = metadata.get("group_id", 0)
            try:
                group_id_int = int(raw_group_id)
            except (ValueError, TypeError):
                group_id_int = 0

            job_metadata: Dict[str, Any] = {
                "job_id": job_id,
                "owner_id": str(owner_id),
                "group_id": group_id_int,
                "group_id_str": str(group_id_int),
                "group_name": str(metadata.get("group_name", "")),
                "handle": handle,
                "group_link": group_link,
                "entity_type": entity_type,
                "data_mode": data_mode,
                "joined_target_group": joined_flag,
                "non_member_access_confirmed": non_member_confirmed,
                "non_member_verification_status": str(
                    metadata.get("non_member_verification_status")
                    or ("PASS_LIVE_NON_MEMBER_CONFIRMED" if mtproto_cfg else "NON_MEMBER_STATE_UNVERIFIED")
                ),
                "directory_status": dir_status,
                "participant_directory_status": dir_status,
                "directory_error": str(dir_error) if dir_error else None,
                "directory_api_restriction": str(dir_error) if dir_error else None,
                "history_status": hist_status,
                "message_history_status": hist_status,
                "history_error": str(hist_error) if hist_error else None,
                "history_api_restriction": str(hist_error) if hist_error else None,
                "directory_participants_retrieved": dir_count,
                "messages_scanned": msgs_scanned,
                "unique_message_authors_observed": unique_authors,
                "total_unique_records": len(deduped_records),
                "completeness_classification": completeness,
                "reported_member_count": reported_count,
                "description_snippet": str(metadata.get("description_snippet") or ""),
                "live_http_reachable": bool(metadata.get("live_http_reachable", True)),
                "mtproto_configured": mtproto_cfg,
                "diagnostic_notice": diag_notice,
                "extraction_diagnostics": metadata.get("extraction_diagnostics"),
                "job_status": effective_status,
                "extracted_at": extracted_at,
            }

            serialized_records: List[Dict[str, Any]] = []
            for rec in deduped_records:
                rec_dict = rec.to_dict(now)
                rec_dict["is_synthetic_fixture"] = is_synthetic
                serialized_records.append(rec_dict)

            jobs_list.append(
                {
                    "metadata": job_metadata,
                    "records": serialized_records,
                }
            )

            doc["jobs"] = jobs_list
            doc["next_job_id"] = job_id + 1
            doc["updated_at"] = now.isoformat()
            self._atomic_write_json(self.extractions_file, doc)

        logger.info(
            "Saved extraction job_id=%d to %s (%d deduplicated member records, status=%s)",
            job_id,
            self.extractions_file,
            len(deduped_records),
            effective_status,
        )
        return job_id

    def get_latest_extraction(
        self,
        owner_id: Optional[int] = None,
        include_partial: bool = True,
    ) -> Optional[Tuple[Dict[str, Any], List[MemberActivityRecord]]]:
        """Reads the most recent matching extraction job from `data/extractions.json`."""
        with self._file_lock():
            doc = self._safe_read_json(self.extractions_file, self._default_extractions_doc)
            jobs_list: List[Dict[str, Any]] = doc.get("jobs", [])

        for entry in reversed(jobs_list):
            meta = entry.get("metadata", {})
            status = str(meta.get("job_status", "COMPLETED"))
            if not include_partial and status != "COMPLETED":
                continue
            if owner_id is not None and str(meta.get("owner_id", "")) != str(owner_id):
                continue
            raw_records = entry.get("records", [])
            records = [MemberActivityRecord.from_dict(r) for r in raw_records]
            return dict(meta), records

        return None

    def get_extraction_by_job_id(
        self,
        job_id: int,
    ) -> Optional[Tuple[Dict[str, Any], List[MemberActivityRecord]]]:
        """Retrieves a specific historical extraction job by `job_id` from `data/extractions.json`."""
        with self._file_lock():
            doc = self._safe_read_json(self.extractions_file, self._default_extractions_doc)
            jobs_list: List[Dict[str, Any]] = doc.get("jobs", [])

        for entry in reversed(jobs_list):
            meta = entry.get("metadata", {})
            if int(meta.get("job_id", 0)) == int(job_id):
                raw_records = entry.get("records", [])
                records = [MemberActivityRecord.from_dict(r) for r in raw_records]
                return dict(meta), records

        return None

    def list_extraction_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns metadata summaries for all saved extractions in `data/extractions.json` (newest first)."""
        with self._file_lock():
            doc = self._safe_read_json(self.extractions_file, self._default_extractions_doc)
            jobs_list: List[Dict[str, Any]] = doc.get("jobs", [])

        summaries: List[Dict[str, Any]] = []
        for entry in reversed(jobs_list):
            meta = dict(entry.get("metadata", {}))
            meta["group_id"] = str(meta.get("group_id_str") or meta.get("group_id") or "0")
            summaries.append(meta)
            if len(summaries) >= limit:
                break
        return summaries

    def to_json_bundle(
        self, metadata: Dict[str, Any], records: List[MemberActivityRecord]
    ) -> Dict[str, Any]:
        """
        Formats a persisted job + records bundle with 64-bit string IDs for safe consumption by TypeScript/React.
        """
        now = datetime.now(timezone.utc)
        is_synthetic = metadata.get("data_mode") == "SYNTHETIC_TEST_SANDBOX"
        serialized_records = []
        for r in records:
            d = r.to_dict(now)
            d["is_synthetic_fixture"] = is_synthetic
            serialized_records.append(d)

        json_meta = dict(metadata)
        json_meta["group_id"] = str(metadata.get("group_id_str") or metadata.get("group_id") or "0")
        return {
            "metadata": json_meta,
            "records": serialized_records,
        }

    @staticmethod
    def _normalize_username(raw_username: str) -> Tuple[str, str]:
        cleaned = (raw_username or "").strip()
        if cleaned.startswith("https://t.me/") or cleaned.startswith("http://t.me/"):
            cleaned = cleaned.split("t.me/", 1)[1].split("/")[0].split("?")[0]
        cleaned = cleaned.lstrip("@").strip()
        if not cleaned or len(cleaned) < 3 or len(cleaned) > 32:
            raise ValueError(f"Invalid Telegram username '{raw_username}'. Provide a handle like @bmanfc.")
        for ch in cleaned:
            if not (ch.isalnum() or ch == "_"):
                raise ValueError(
                    f"Invalid character in Telegram username '@{cleaned}'. Only letters, numbers, and underscores are allowed."
                )
        return cleaned.lower(), f"@{cleaned}"

    def grant_user_by_username(
        self,
        username: str,
        granted_by: int,
        role: str = "operator",
        user_id: Optional[int] = None,
        display_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Saves an authorized bot username in `data/settings.json`.
        """
        uname_lower, uname_display = self._normalize_username(username)
        norm_role = (role or "operator").strip().lower()
        if norm_role not in ("owner", "operator", "viewer"):
            norm_role = "operator"

        now_iso = datetime.now(timezone.utc).isoformat()
        verified_iso = now_iso if (user_id is not None and int(user_id) > 0) else None

        with self._file_lock():
            settings = self._safe_read_json(self.settings_file, self._default_settings_doc)
            users_list: List[Dict[str, Any]] = settings.get("authorized_users", [])
            if not isinstance(users_list, list):
                users_list = []

            existing_entry: Optional[Dict[str, Any]] = None
            for u in users_list:
                if str(u.get("username_lower", "")).lower() == uname_lower:
                    existing_entry = u
                    break

            effective_uid = (
                str(int(user_id))
                if (user_id is not None and int(user_id) > 0)
                else (existing_entry.get("user_id") if existing_entry else None)
            )
            effective_name = display_name or (existing_entry.get("display_name") if existing_entry else None)
            effective_verified_at = verified_iso or (existing_entry.get("verified_at") if existing_entry else None)

            record = {
                "username_lower": uname_lower,
                "username": uname_display,
                "user_id": str(effective_uid) if effective_uid is not None else None,
                "display_name": str(effective_name) if effective_name else None,
                "role": norm_role,
                "granted_by": str(int(granted_by)),
                "granted_at": now_iso,
                "verified_at": str(effective_verified_at) if effective_verified_at else None,
                "verified": bool(effective_verified_at is not None or effective_uid is not None),
            }

            if existing_entry is not None:
                existing_entry.update(record)
            else:
                users_list.insert(0, record)

            settings["authorized_users"] = users_list
            settings["updated_at"] = now_iso
            self._atomic_write_json(self.settings_file, settings)

        return record

    def revoke_user_by_username(self, username: str) -> bool:
        """Removes a username from `data/settings.json`."""
        uname_lower, _ = self._normalize_username(username)
        with self._file_lock():
            settings = self._safe_read_json(self.settings_file, self._default_settings_doc)
            users_list: List[Dict[str, Any]] = settings.get("authorized_users", [])
            if not isinstance(users_list, list):
                return False
            filtered = [u for u in users_list if str(u.get("username_lower", "")).lower() != uname_lower]
            deleted = len(filtered) < len(users_list)
            if deleted:
                settings["authorized_users"] = filtered
                settings["updated_at"] = datetime.now(timezone.utc).isoformat()
                self._atomic_write_json(self.settings_file, settings)
        return deleted

    def list_authorized_users(self) -> List[Dict[str, Any]]:
        """Lists authorized usernames stored in `data/settings.json`."""
        with self._file_lock():
            settings = self._safe_read_json(self.settings_file, self._default_settings_doc)
            users_list = settings.get("authorized_users", [])
            return list(users_list) if isinstance(users_list, list) else []

    def verify_and_check_user_access(
        self,
        user_id: Optional[int],
        username: Optional[str],
        owner_id: int,
        owner_username: str = "Bman_Dev",
        display_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Checks bot user access against `OWNER_TELEGRAM_ID` and `data/settings.json`.
        """
        clean_uname = (username or "").strip().lstrip("@").lower()
        clean_owner_uname = (owner_username or "Bman_Dev").strip().lstrip("@").lower()

        if user_id is not None and int(owner_id) > 0 and int(user_id) == int(owner_id):
            return {
                "authorized": True,
                "is_owner": True,
                "role": "owner",
                "username": f"@{owner_username.lstrip('@')}",
                "user_id": str(user_id),
                "verified": True,
            }

        if clean_uname and clean_uname == clean_owner_uname and (user_id is None or int(user_id) == int(owner_id)):
            return {
                "authorized": True,
                "is_owner": True,
                "role": "owner",
                "username": f"@{owner_username.lstrip('@')}",
                "user_id": str(user_id or owner_id),
                "verified": True,
            }

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._file_lock():
            settings = self._safe_read_json(self.settings_file, self._default_settings_doc)
            users_list: List[Dict[str, Any]] = settings.get("authorized_users", [])
            if not isinstance(users_list, list):
                users_list = []

            matched_entry: Optional[Dict[str, Any]] = None
            if clean_uname:
                for u in users_list:
                    if str(u.get("username_lower", "")).lower() == clean_uname:
                        matched_entry = u
                        break

            if matched_entry is None and user_id is not None and int(user_id) > 0:
                for u in users_list:
                    if str(u.get("user_id") or "") == str(int(user_id)):
                        matched_entry = u
                        break

            if matched_entry is None:
                return {
                    "authorized": False,
                    "is_owner": False,
                    "role": "unauthorized",
                    "username": f"@{clean_uname}" if clean_uname else None,
                    "user_id": str(user_id) if user_id else None,
                    "verified": False,
                    "owner_contact": f"@{owner_username.lstrip('@')}",
                }

            new_uid = str(int(user_id)) if (user_id is not None and int(user_id) > 0) else matched_entry.get("user_id")
            new_name = display_name or matched_entry.get("display_name")
            new_verified_at = matched_entry.get("verified_at") or now_iso

            if (
                new_uid != matched_entry.get("user_id")
                or new_name != matched_entry.get("display_name")
                or not matched_entry.get("verified_at")
            ):
                matched_entry["user_id"] = new_uid
                matched_entry["display_name"] = new_name
                matched_entry["verified_at"] = new_verified_at
                matched_entry["verified"] = True
                settings["updated_at"] = now_iso
                self._atomic_write_json(self.settings_file, settings)

            return {
                "authorized": True,
                "is_owner": matched_entry.get("role") == "owner",
                "role": str(matched_entry.get("role", "operator")),
                "username": str(matched_entry.get("username")),
                "user_id": str(new_uid) if new_uid is not None else None,
                "display_name": new_name,
                "verified": True,
                "verified_at": str(new_verified_at),
            }


# Backwards-compatible alias so existing imports (`from database import AnalyticsDatabase`) work seamlessly
AnalyticsDatabase = LocalJsonStorage


def _cli_main() -> None:
    """
    CLI bridge allowing server.ts and bot.py to share `data/extractions.json` and `data/settings.json`.
    Usage:
      python3 telegram_analytics_bot/database.py latest [owner_id]
      python3 telegram_analytics_bot/database.py history [limit]
      python3 telegram_analytics_bot/database.py job <job_id>
      python3 telegram_analytics_bot/database.py save   (reads JSON payload from stdin)
      python3 telegram_analytics_bot/database.py settings
      python3 telegram_analytics_bot/database.py users
      python3 telegram_analytics_bot/database.py grant <username> <granted_by> [role] [user_id] [display_name]
      python3 telegram_analytics_bot/database.py revoke <username>
      python3 telegram_analytics_bot/database.py check_access <owner_id> <user_id_or_0> <username_or_empty>
    """
    cmd = sys.argv[1] if len(sys.argv) > 1 else "latest"
    store = LocalJsonStorage()

    if cmd == "latest":
        owner_arg = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else None
        latest = store.get_latest_extraction(owner_id=owner_arg, include_partial=True)
        if not latest:
            print(json.dumps(None))
            return
        meta, recs = latest
        print(json.dumps(store.to_json_bundle(meta, recs)))
        return

    if cmd == "history":
        limit_arg = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 50
        print(json.dumps(store.list_extraction_history(limit=limit_arg)))
        return

    if cmd == "job":
        job_id_arg = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 0
        found = store.get_extraction_by_job_id(job_id_arg)
        if not found:
            print(json.dumps(None))
            return
        print(json.dumps(store.to_json_bundle(found[0], found[1])))
        return

    if cmd == "save":
        raw_stdin = sys.stdin.read()
        payload = json.loads(raw_stdin)
        owner_id = int(payload.get("owner_id") or 0)
        metadata = payload["metadata"]
        raw_records = payload.get("records", [])
        job_status = payload.get("job_status") or metadata.get("job_status") or "COMPLETED"
        parsed_records = [MemberActivityRecord.from_dict(r) for r in raw_records]
        job_id = store.save_extraction_job(owner_id, metadata, parsed_records, job_status=job_status)
        loaded = store.get_extraction_by_job_id(job_id)
        if loaded:
            print(json.dumps(store.to_json_bundle(loaded[0], loaded[1])))
        else:
            metadata["job_id"] = job_id
            print(json.dumps(store.to_json_bundle(metadata, parsed_records)))
        return

    if cmd == "settings":
        print(json.dumps(store.get_settings()))
        return

    if cmd == "users":
        print(json.dumps(store.list_authorized_users()))
        return

    if cmd == "grant":
        uname = sys.argv[2] if len(sys.argv) > 2 else ""
        granted_by = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 0
        role = sys.argv[4] if len(sys.argv) > 4 else "operator"
        uid = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5].isdigit() and int(sys.argv[5]) > 0 else None
        dname = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] else None
        record = store.grant_user_by_username(uname, granted_by=granted_by, role=role, user_id=uid, display_name=dname)
        print(json.dumps(record))
        return

    if cmd == "revoke":
        uname = sys.argv[2] if len(sys.argv) > 2 else ""
        revoked = store.revoke_user_by_username(uname)
        print(json.dumps({"revoked": revoked, "username": uname}))
        return

    if cmd == "check_access":
        owner_id = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 0
        uid_raw = sys.argv[3] if len(sys.argv) > 3 else "0"
        uid = int(uid_raw) if uid_raw.isdigit() and int(uid_raw) > 0 else None
        uname = sys.argv[4] if len(sys.argv) > 4 else ""
        owner_uname = os.getenv("OWNER_TELEGRAM_USERNAME", "Bman_Dev")
        res = store.verify_and_check_user_access(uid, uname, owner_id=owner_id, owner_username=owner_uname)
        print(json.dumps(res))
        return


if __name__ == "__main__":
    _cli_main()
