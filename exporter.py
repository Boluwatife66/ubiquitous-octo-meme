"""
TelePulse Community Analytics — Canonical CSV & TXT Report Exporter
Generates UTF-8 CSV spreadsheets and plain-text username/ID lists from extracted records.
Strictly preserves real Telegram user IDs, usernames (or id:<user_id> when null), and completeness metadata.
"""

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from activity_tracker import MemberActivityRecord


def filter_export_records(
    records: List[MemberActivityRecord],
    filter_key: str = "all",
    reference_time: Optional[datetime] = None,
) -> List[MemberActivityRecord]:
    now = reference_time or datetime.now(timezone.utc)
    return [r for r in records if r.matches_filter(filter_key, now)]


def generate_csv_bytes(
    records: List[MemberActivityRecord],
    metadata: Optional[Dict[str, Any]] = None,
    filter_key: str = "all",
    reference_time: Optional[datetime] = None,
) -> bytes:
    now = reference_time or datetime.now(timezone.utc)
    filtered = filter_export_records(records, filter_key, now)
    meta = metadata or {}
    job_id = str(meta.get("job_id", 1))
    completeness = str(
        meta.get("completeness_classification")
        or "PARTIAL_OR_SAMPLED_EXTRACTION"
    )

    output = io.StringIO()
    writer = csv.writer(output, delimiter=",", lineterminator="\n")
    writer.writerow(
        [
            "user_id",
            "username",
            "display_name",
            "group_id",
            "group_name",
            "activity_status",
            "total_messages_observed",
            "first_observed_message_utc",
            "last_observed_message_utc",
            "in_participant_directory",
            "source_method",
            "completeness_classification",
            "job_id",
        ]
    )

    for rec in filtered:
        writer.writerow(
            [
                str(rec.user_id),
                rec.username or "",
                rec.display_name,
                str(rec.group_id),
                rec.group_name,
                rec.compute_status(now),
                int(rec.total_messages_observed),
                rec.first_observed_message_at.astimezone(timezone.utc).isoformat()
                if rec.first_observed_message_at
                else "NONE",
                rec.last_observed_message_at.astimezone(timezone.utc).isoformat()
                if rec.last_observed_message_at
                else "NONE",
                "TRUE" if rec.in_participant_directory else "FALSE",
                rec.source_method,
                completeness,
                job_id,
            ]
        )

    return output.getvalue().encode("utf-8-sig")


def generate_txt_bytes(
    records: List[MemberActivityRecord],
    filter_label: str = "all",
    metadata: Optional[Dict[str, Any]] = None,
    reference_time: Optional[datetime] = None,
) -> bytes:
    now = reference_time or datetime.now(timezone.utc)
    filtered = filter_export_records(records, filter_label, now)
    meta = metadata or {}
    job_id = str(meta.get("job_id", 1))
    completeness = str(
        meta.get("completeness_classification")
        or "PARTIAL_OR_SAMPLED_EXTRACTION"
    )

    lines = [
        f"# TelePulse Authorized Community Analytics Export ({filter_label.upper()})",
        f"# Job ID: {job_id}",
        f"# Completeness Classification: {completeness}",
        f"# Generated UTC: {now.isoformat()}",
        f"# Total Exported Records: {len(filtered)}",
        "# Format: username_or_id | display_name | activity_status | directory | messages_observed | last_message_utc",
        "-" * 106,
    ]
    for rec in filtered:
        handle = rec.username if rec.username else f"id:{rec.user_id}"
        dir_flag = "DIR:YES" if rec.in_participant_directory else "DIR:NO"
        last_str = (
            rec.last_observed_message_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            if rec.last_observed_message_at
            else "NO_OBSERVED_MESSAGES"
        )
        lines.append(
            f"{handle:<24} | {rec.display_name:<26} | {rec.compute_status(now):<17} | "
            f"{dir_flag:<7} | msgs:{rec.total_messages_observed:<5} | {last_str}"
        )
    return "\n".join(lines).encode("utf-8")


def generate_usernames_only_txt_bytes(
    records: List[MemberActivityRecord],
    filter_label: str = "all",
    reference_time: Optional[datetime] = None,
) -> bytes:
    """
    Generates a plain-text UTF-8 file containing ONLY deduplicated @usernames (one per line)
    and nothing else — no headers, no comments, no display names, no numeric IDs, no timestamps.
    """
    now = reference_time or datetime.now(timezone.utc)
    filtered = filter_export_records(records, filter_label, now)
    seen = set()
    usernames: List[str] = []
    for rec in filtered:
        raw = (rec.username or "").strip()
        if not raw:
            continue
        normalized = raw if raw.startswith("@") else f"@{raw}"
        lower = normalized.lower()
        if lower not in seen:
            seen.add(lower)
            usernames.append(normalized)
    return "\n".join(usernames).encode("utf-8")

