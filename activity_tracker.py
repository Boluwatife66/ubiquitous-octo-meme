"""
TelePulse Community Analytics — Sliding-Window Message Activity Classifier
Strictly separates observed message activity from Telegram online status.
Members present in the participant directory with zero observed messages in the scanned
window are classified as UNKNOWN (never falsely assumed inactive).
"""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Union


@dataclass
class MemberActivityRecord:
    user_id: int
    username: Optional[str]
    display_name: str
    group_id: int
    group_name: str
    first_observed_message_at: Optional[datetime]
    last_observed_message_at: Optional[datetime]
    total_messages_observed: int
    in_participant_directory: bool
    source_method: str  # "directory_and_messages" | "messages_only" | "directory_only"

    def compute_status(
        self,
        reference_time: Optional[datetime] = None,
        history_coverage_days: Optional[float] = None,
    ) -> str:
        """
        Evaluates activity strictly from observed message timestamps.
        Never uses Telegram online/last-seen status.

        Mutually-exclusive bucket codes returned:
        - UNKNOWN: 0 observed messages or no message timestamp
        - ACTIVE_5H: Latest message <= 5 hours ago
        - ACTIVE_10H: Latest message > 5 hours and <= 10 hours ago
        - ACTIVE_24H: Latest message > 10 hours and <= 24 hours ago
        - ACTIVE_7D: Latest message > 24 hours and <= 7 days ago
        - ACTIVE_30D: Latest message > 7 days and <= 30 days ago
        - INACTIVE_30D_PLUS: Latest message > 30 days ago (when observed)
        """
        if self.total_messages_observed <= 0 or self.last_observed_message_at is None:
            return "UNKNOWN"

        now = reference_time or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        last_msg = self.last_observed_message_at
        if last_msg.tzinfo is None:
            last_msg = last_msg.replace(tzinfo=timezone.utc)

        delta = max(timedelta(0), now - last_msg)
        hours = delta.total_seconds() / 3600.0
        days = delta.total_seconds() / 86400.0

        if hours <= 5.0:
            return "ACTIVE_5H"
        if hours <= 10.0:
            return "ACTIVE_10H"
        if hours <= 24.0:
            return "ACTIVE_24H"
        if days <= 7.0:
            return "ACTIVE_7D"
        if days <= 30.0:
            return "ACTIVE_30D"

        if history_coverage_days is not None and history_coverage_days < 30.0:
            # Even if coverage metadata is short, an observed timestamp > 30d proves >30d since that message
            return "INACTIVE_30D_PLUS"
        return "INACTIVE_30D_PLUS"

    def compute_display_bucket(self, reference_time: Optional[datetime] = None) -> str:
        """
        Returns a human-readable, non-overlapping interval label for UI display.
        """
        code = self.compute_status(reference_time)
        mapping = {
            "ACTIVE_5H": "Active <= 5h",
            "ACTIVE_10H": "Active 5-10h",
            "ACTIVE_24H": "Active 10-24h",
            "ACTIVE_7D": "Active 1-7d",
            "ACTIVE_30D": "Active 7-30d",
            "INACTIVE_30D_PLUS": "No observed posts > 30d",
            "UNKNOWN": "UNKNOWN (0 observed posts)",
        }
        return mapping.get(code, "UNKNOWN (0 observed posts)")

    def matches_filter(
        self,
        filter_key: str,
        reference_time: Optional[datetime] = None,
        history_coverage_days: Optional[float] = None,
    ) -> bool:
        """
        Supported filter keys:
        - all: All extracted records
        - active: Any record with >= 1 observed message within 30 days
        - active_5h: Observed message within <= 5 hours
        - active_10h: Observed message within <= 10 hours (inclusive)
        - active_24h: Observed message within <= 24 hours (inclusive)
        - active_7d: Observed message within <= 7 days (inclusive)
        - active_30d: Observed message within <= 30 days (inclusive)
        - inactive: Observed message older than 7 days (with sufficient history coverage)
        - inactive_7d: Observed message history exists, latest message > 7 days ago
        - inactive_30d: Observed message history exists, latest message > 30 days ago
        - unknown: Member with 0 observed messages in scanned history
        - has_username: Record has a non-null public @username
        - no_username: Record has username is None
        """
        key = (filter_key or "all").strip().lower()
        if key == "all":
            return True
        if key == "has_username":
            return bool(self.username)
        if key == "no_username":
            return not bool(self.username)

        is_unknown = self.total_messages_observed <= 0 or self.last_observed_message_at is None
        if key == "unknown":
            return is_unknown
        if is_unknown:
            return False

        now = reference_time or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        last_msg = self.last_observed_message_at
        assert last_msg is not None
        if last_msg.tzinfo is None:
            last_msg = last_msg.replace(tzinfo=timezone.utc)

        delta = max(timedelta(0), now - last_msg)

        if key == "active_5h":
            return delta <= timedelta(hours=5)
        if key == "active_10h":
            return delta <= timedelta(hours=10)
        if key == "active_24h":
            return delta <= timedelta(hours=24)
        if key == "active_7d":
            return delta <= timedelta(days=7)
        if key in ("active_30d", "active"):
            return delta <= timedelta(days=30)
        if key in ("inactive_7d", "inactive"):
            if history_coverage_days is not None and history_coverage_days < 7.0 and delta <= timedelta(days=7):
                return False
            return delta > timedelta(days=7)
        if key == "inactive_30d":
            if history_coverage_days is not None and history_coverage_days < 30.0 and delta <= timedelta(days=30):
                return False
            return delta > timedelta(days=30)

        return True

    def to_dict(self, reference_time: Optional[datetime] = None) -> Dict[str, Any]:
        """
        JSON-safe serialization preserving 64-bit Telegram IDs as decimal strings
        to prevent precision loss across Python -> Node.js / browser boundaries.
        """
        now = reference_time or datetime.now(timezone.utc)
        first_iso = (
            self.first_observed_message_at.astimezone(timezone.utc).isoformat()
            if self.first_observed_message_at
            else None
        )
        last_iso = (
            self.last_observed_message_at.astimezone(timezone.utc).isoformat()
            if self.last_observed_message_at
            else None
        )
        return {
            "user_id": str(self.user_id),
            "username": self.username if self.username else None,
            "display_name": self.display_name,
            "group_id": str(self.group_id),
            "group_name": self.group_name,
            "first_observed_message_at": first_iso,
            "last_observed_message_at": last_iso,
            "total_messages_observed": int(self.total_messages_observed),
            "in_participant_directory": bool(self.in_participant_directory),
            "source_method": self.source_method,
            "activity_status": self.compute_status(now),
            "activity_bucket_label": self.compute_display_bucket(now),
            "is_synthetic_fixture": False,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MemberActivityRecord":
        def _parse_dt(val: Any) -> Optional[datetime]:
            if not val:
                return None
            if isinstance(val, datetime):
                return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
            dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

        raw_uname = data.get("username")
        uname = str(raw_uname).strip() if raw_uname else None
        if uname and not uname.startswith("@"):
            uname = f"@{uname}"

        return cls(
            user_id=int(data["user_id"]),
            username=uname,
            display_name=str(data.get("display_name") or f"User {data['user_id']}"),
            group_id=int(data.get("group_id", 0)),
            group_name=str(data.get("group_name") or ""),
            first_observed_message_at=_parse_dt(data.get("first_observed_message_at")),
            last_observed_message_at=_parse_dt(data.get("last_observed_message_at")),
            total_messages_observed=int(data.get("total_messages_observed", 0)),
            in_participant_directory=bool(data.get("in_participant_directory", False)),
            source_method=str(data.get("source_method") or "directory_only"),
        )


def merge_member_records(
    existing: MemberActivityRecord, incoming: MemberActivityRecord
) -> MemberActivityRecord:
    """
    Merges two MemberActivityRecord instances sharing the same real Telegram user_id.
    Preserves directory membership, sums or reconciles message counts, and retains earliest/latest timestamps.
    """
    if int(existing.user_id) != int(incoming.user_id):
        raise ValueError(f"Cannot merge records with different user_ids: {existing.user_id} vs {incoming.user_id}")

    username = existing.username or incoming.username
    display_name = existing.display_name
    if (not display_name or display_name.startswith("User ")) and incoming.display_name:
        display_name = incoming.display_name

    in_dir = bool(existing.in_participant_directory or incoming.in_participant_directory)
    total_msgs = int(existing.total_messages_observed) + int(incoming.total_messages_observed)

    first_candidates = [
        dt for dt in (existing.first_observed_message_at, incoming.first_observed_message_at) if dt is not None
    ]
    last_candidates = [
        dt for dt in (existing.last_observed_message_at, incoming.last_observed_message_at) if dt is not None
    ]
    first_dt = min(first_candidates) if first_candidates else None
    last_dt = max(last_candidates) if last_candidates else None

    if in_dir and total_msgs > 0:
        source_method = "directory_and_messages"
    elif in_dir:
        source_method = "directory_only"
    else:
        source_method = "messages_only"

    return MemberActivityRecord(
        user_id=int(existing.user_id),
        username=username,
        display_name=display_name,
        group_id=int(existing.group_id or incoming.group_id),
        group_name=existing.group_name or incoming.group_name,
        first_observed_message_at=first_dt,
        last_observed_message_at=last_dt,
        total_messages_observed=total_msgs,
        in_participant_directory=in_dir,
        source_method=source_method,
    )


def summarize_community_activity(
    records: List[MemberActivityRecord], reference_time: Optional[datetime] = None
) -> Dict[str, int]:
    now = reference_time or datetime.now(timezone.utc)
    return {
        "total_records": len(records),
        "with_username": sum(1 for r in records if r.username),
        "without_username": sum(1 for r in records if not r.username),
        "in_directory": sum(1 for r in records if r.in_participant_directory),
        "messages_only": sum(1 for r in records if not r.in_participant_directory and r.total_messages_observed > 0),
        "directory_and_messages": sum(
            1 for r in records if r.in_participant_directory and r.total_messages_observed > 0
        ),
        "active_5h": sum(1 for r in records if r.matches_filter("active_5h", now)),
        "active_10h": sum(1 for r in records if r.matches_filter("active_10h", now)),
        "active_24h": sum(1 for r in records if r.matches_filter("active_24h", now)),
        "active_7d": sum(1 for r in records if r.matches_filter("active_7d", now)),
        "active_30d": sum(1 for r in records if r.matches_filter("active_30d", now)),
        "inactive_7d": sum(1 for r in records if r.matches_filter("inactive_7d", now)),
        "inactive_30d": sum(1 for r in records if r.matches_filter("inactive_30d", now)),
        "unknown": sum(1 for r in records if r.matches_filter("unknown", now)),
    }
