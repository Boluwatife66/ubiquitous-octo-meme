"""
TelePulse Community Analytics — Non-Member Read-Only MTProto Extractor
Enforces all 10 Strict Non-Member Extraction Rules:
1. NEVER calls join_chat(), JoinChannelRequest, ImportChatInviteRequest, AddChatUserRequest, or InviteToChannelRequest.
2. NEVER requires the authorized account to become a member of the target group.
3. Resolves public group links without joining via client.get_entity().
4. Attempts official MTProto participant retrieval without joining:
   - ChannelParticipantsAdmins() (extracts creators & administrators)
   - ChannelParticipantsRecent() (paginates recent members)
   - ChannelParticipantsSearch(q=prefix) (optional prefix partitioning with deduplication)
5. Extracts all non-bot participants returned, including administrators and members without usernames.
6. If Telegram denies participant-list access, records the exact API error and falls back to public message history.
7. Extracts usernames & real 64-bit user IDs of observed message authors and calculates first/latest UTC timestamps.
8. Explicitly distinguishes partial/message-author extractions from complete group membership.
9. Never fabricates missing usernames, user IDs, or activity records.
10. Never attempts to bypass Telegram privacy restrictions.
"""

import asyncio
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set, Tuple

_PYDEPS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".pydeps"))
if os.path.isdir(_PYDEPS_DIR) and _PYDEPS_DIR not in sys.path:
    sys.path.insert(0, _PYDEPS_DIR)

try:
    from telethon import TelegramClient
    from telethon.errors import (
        ChannelPrivateError,
        ChatAdminRequiredError,
        FloodWaitError,
        RPCError,
        UserNotParticipantError,
        UsernameInvalidError,
        UsernameNotOccupiedError,
    )
    from telethon.tl.functions.channels import GetParticipantsRequest
    from telethon.tl.functions.messages import GetHistoryRequest
    from telethon.tl.types import (
        ChannelParticipantsAdmins,
        ChannelParticipantsRecent,
        ChannelParticipantsSearch,
    )
except ImportError:
    TelegramClient = Any  # type: ignore

    class RPCError(Exception):
        def __init__(self, request: Any = None, message: str = "RPCError") -> None:
            super().__init__(message)
            self.request = request

    class ChannelPrivateError(RPCError):
        pass

    class ChatAdminRequiredError(RPCError):
        pass

    class UserNotParticipantError(RPCError):
        pass

    class UsernameInvalidError(RPCError):
        pass

    class UsernameNotOccupiedError(RPCError):
        pass

    class FloodWaitError(RPCError):
        def __init__(self, request: Any = None, capture: int = 5) -> None:
            super().__init__(request, f"A wait of {capture} seconds is required")
            self.seconds = capture

    class ChannelParticipantsRecent:
        pass

    class ChannelParticipantsAdmins:
        pass

    class ChannelParticipantsSearch:
        def __init__(self, q: str) -> None:
            self.q = q

    class GetParticipantsRequest:
        def __init__(self, channel: Any, filter: Any, offset: int, limit: int, hash: int = 0) -> None:
            self.channel = channel
            self.filter = filter
            self.offset = offset
            self.limit = limit
            self.hash = hash

    class GetHistoryRequest:
        def __init__(
            self,
            peer: Any,
            offset_id: int,
            offset_date: Any,
            add_offset: int,
            limit: int,
            max_id: int,
            min_id: int,
            hash: int = 0,
        ) -> None:
            self.peer = peer
            self.offset_id = offset_id
            self.offset_date = offset_date
            self.add_offset = add_offset
            self.limit = limit
            self.max_id = max_id
            self.min_id = min_id
            self.hash = hash

from activity_tracker import MemberActivityRecord
from logger import configure_logger, redact_secrets

logger = configure_logger("telepulse.extractor")

_VALID_USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{3,30}[a-zA-Z0-9]$")
_FORBIDDEN_JOIN_REQUEST_NAMES = frozenset(
    {
        "JoinChannelRequest",
        "ImportChatInviteRequest",
        "AddChatUserRequest",
        "InviteToChannelRequest",
        "CheckChatInviteRequest",
    }
)


class NonMemberPolicyViolationError(RuntimeError):
    """Raised if any code attempts to join a group, import an invite, or add/invite users."""


class ExtractionCancelledError(RuntimeError):
    """Raised when the user cancels an active extraction job via /cancel or dashboard Cancel."""

    def __init__(
        self,
        message: str,
        partial_metadata: Optional[Dict[str, Any]] = None,
        partial_records: Optional[List[MemberActivityRecord]] = None,
    ) -> None:
        super().__init__(message)
        self.partial_metadata = partial_metadata or {}
        self.partial_records = partial_records or []


class InvalidPublicLinkError(ValueError):
    """Raised when a user supplies a malformed or private invite link instead of a public group link."""

    def __init__(
        self,
        message: str,
        rpc_exception_class: Optional[str] = None,
        rpc_safe_message: Optional[str] = None,
        diagnostic_status: str = "USERNAME_NOT_FOUND",
    ) -> None:
        super().__init__(message)
        self.rpc_exception_class = rpc_exception_class
        self.rpc_safe_message = rpc_safe_message
        self.diagnostic_status = diagnostic_status


def unwrap_rpc_exception(exc: BaseException) -> Tuple[str, str]:
    """
    Extracts the genuine Telegram RPC exception class name and a secret-redacted error message.
    Telethon's client.get_entity() often wraps UsernameNotOccupiedError inside ValueError.__cause__.
    """
    cause = getattr(exc, "__cause__", None)
    target = cause if (isinstance(exc, ValueError) and cause is not None) else exc
    exc_class = type(target).__name__
    safe_msg = redact_secrets(str(target))
    return exc_class, safe_msg


def assert_non_joining_request(request: Any) -> None:
    """
    Centralized Rule 1 Guard: Verifies before transmission that no MTProto request
    is a group-joining, invite-importing, or user-inviting RPC.
    """
    if request is None:
        return
    req_name = request if isinstance(request, str) else type(request).__name__
    lower_name = req_name.lower()
    if (
        req_name in _FORBIDDEN_JOIN_REQUEST_NAMES
        or "join" in lower_name
        or "importchatinvite" in lower_name
        or "invite" in lower_name
        or "addchatuser" in lower_name
    ):
        raise NonMemberPolicyViolationError(
            f"STRICT RULE VIOLATION: Prohibited MTProto request '{req_name}' blocked before transmission. "
            "TelePulse operates strictly in non-member read-only mode and never joins external groups."
        )


class NonJoiningClientWrapper:
    """
    Wraps any Telethon/MTProto client so that EVERY request invocation is automatically
    inspected by assert_non_joining_request() before transmission, and prohibited helper
    methods like join_chat() are unconditionally blocked.
    """

    def __init__(self, underlying_client: Any) -> None:
        self._client = underlying_client

    async def __call__(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        assert_non_joining_request(request)
        return await self._client(request, *args, **kwargs)

    async def get_entity(self, entity: Any) -> Any:
        if isinstance(entity, str) and ("+" in entity or "joinchat" in entity.lower()):
            raise NonMemberPolicyViolationError(
                "STRICT RULE VIOLATION: Private invite links cannot be passed to get_entity()."
            )
        return await self._client.get_entity(entity)

    async def join_chat(self, *args: Any, **kwargs: Any) -> Any:
        raise NonMemberPolicyViolationError(
            "STRICT RULE VIOLATION: join_chat() is prohibited. TelePulse never joins target groups."
        )

    def __getattr__(self, name: str) -> Any:
        if "join" in name.lower() or "invite" in name.lower():
            raise NonMemberPolicyViolationError(
                f"STRICT RULE VIOLATION: Client method '{name}' is prohibited under the non-member policy."
            )
        return getattr(self._client, name)


def validate_and_normalize_group_link(raw_link: str) -> str:
    """
    Validates and normalizes a public Telegram community link or @username.
    Explicitly rejects private invite links (t.me/+..., t.me/joinchat/...) and invalid handles.
    """
    if not raw_link or not raw_link.strip():
        raise InvalidPublicLinkError(
            "Group link cannot be empty. Provide a public link like https://t.me/flashfreelancetoken."
        )

    cleaned = raw_link.strip()

    if re.search(r"(t\.me|telegram\.me|telegram\.dog)/(\+|joinchat/)", cleaned, flags=re.IGNORECASE) or cleaned.startswith("+"):
        raise InvalidPublicLinkError(
            "Private invite links (t.me/+... or t.me/joinchat/...) require joining and are strictly prohibited. "
            "Provide a public Telegram community link or @username."
        )

    if re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        if not re.match(r"^https?://(www\.)?(t\.me|telegram\.me|telegram\.dog)/", cleaned, flags=re.IGNORECASE):
            raise InvalidPublicLinkError(
                f"Unsupported URL domain in '{raw_link}'. Only official t.me or telegram.me links are accepted."
            )
        cleaned = re.sub(
            r"^https?://(www\.)?(t\.me|telegram\.me|telegram\.dog)/",
            "",
            cleaned,
            flags=re.IGNORECASE,
        )
    elif re.match(r"^(www\.)?(t\.me|telegram\.me|telegram\.dog)/", cleaned, flags=re.IGNORECASE):
        cleaned = re.sub(
            r"^(www\.)?(t\.me|telegram\.me|telegram\.dog)/",
            "",
            cleaned,
            flags=re.IGNORECASE,
        )

    if cleaned.lower().startswith("s/"):
        cleaned = cleaned[2:]

    if cleaned.startswith("+") or cleaned.lower().startswith("joinchat/"):
        raise InvalidPublicLinkError(
            "Private invite links require joining and are strictly prohibited."
        )

    cleaned = cleaned.lstrip("@").split("?")[0].split("/")[0].strip()

    if not _VALID_USERNAME_RE.match(cleaned):
        raise InvalidPublicLinkError(
            f"Invalid Telegram public username '@{cleaned}'. Public usernames must be 5–32 alphanumeric/underscore "
            "characters, start with a letter, and not end with an underscore."
        )

    return cleaned


async def _sleep_with_cancel(seconds: float, cancel_event: Optional[asyncio.Event]) -> None:
    if seconds <= 0:
        return
    if cancel_event is None:
        await asyncio.sleep(seconds)
        return
    try:
        await asyncio.wait_for(cancel_event.wait(), timeout=seconds)
        raise ExtractionCancelledError("Extraction cancelled by owner during backoff wait.")
    except asyncio.TimeoutError:
        return


async def call_with_floodwait_retry(
    operation_name: str,
    coro_factory: Callable[[], Coroutine[Any, Any, Any]],
    max_retries: int = 4,
    max_floodwait_seconds: int = 300,
    cancel_event: Optional[asyncio.Event] = None,
    request_to_check: Any = None,
) -> Any:
    """
    Executes an MTProto coroutine factory with centralized non-joining check
    and automatic FloodWaitError backoff and retry.
    """
    if request_to_check is not None:
        assert_non_joining_request(request_to_check)

    attempt = 0
    while True:
        if cancel_event and cancel_event.is_set():
            raise ExtractionCancelledError(f"Extraction cancelled before {operation_name}.")
        try:
            return await coro_factory()
        except NonMemberPolicyViolationError:
            raise
        except FloodWaitError as fw:
            attempt += 1
            wait_secs = int(getattr(fw, "seconds", 5)) + 1
            logger.warning(
                "FloodWaitError on %s (attempt %d/%d): Telegram requested %ds wait.",
                operation_name,
                attempt,
                max_retries,
                wait_secs,
            )
            if wait_secs > max_floodwait_seconds:
                err = RuntimeError(
                    f"Telegram FloodWaitError requires {wait_secs}s (> max allowed {max_floodwait_seconds}s) "
                    f"during {operation_name}. Aborting safely to protect account."
                )
                setattr(err, "rpc_exception_class", "FloodWaitError")
                setattr(err, "rpc_safe_message", f"FloodWaitError: wait of {wait_secs}s required")
                setattr(err, "diagnostic_status", "RATE_LIMITED")
                raise err from fw
            if attempt > max_retries:
                err = RuntimeError(
                    f"Exceeded maximum retries ({max_retries}) due to repeated FloodWaitErrors on {operation_name}."
                )
                setattr(err, "rpc_exception_class", "FloodWaitError")
                setattr(err, "rpc_safe_message", f"Repeated FloodWaitError after {max_retries} retries")
                setattr(err, "diagnostic_status", "RATE_LIMITED")
                raise err from fw
            await _sleep_with_cancel(wait_secs, cancel_event)


def _ingest_user_entity(
    user: Any,
    records_by_id: Dict[int, MemberActivityRecord],
    group_id: int,
    group_title: str,
) -> bool:
    """
    Rule 5 & 9: Extracts participant (including admins and users without usernames).
    Never fabricates missing usernames. Returns True if a new unique user was added.
    """
    if getattr(user, "bot", False) or getattr(user, "deleted", False):
        return False
    raw_id = getattr(user, "id", None)
    if raw_id is None:
        return False
    uid = int(raw_id)
    if uid <= 0:
        return False

    first_name = getattr(user, "first_name", "") or ""
    last_name = getattr(user, "last_name", "") or ""
    display_name = f"{first_name} {last_name}".strip() or f"User {uid}"
    raw_uname = getattr(user, "username", None)
    username = f"@{raw_uname.lstrip('@')}" if raw_uname else None

    if uid not in records_by_id:
        records_by_id[uid] = MemberActivityRecord(
            user_id=uid,
            username=username,
            display_name=display_name,
            group_id=group_id,
            group_name=group_title,
            first_observed_message_at=None,
            last_observed_message_at=None,
            total_messages_observed=0,
            in_participant_directory=True,
            source_method="directory_only",
        )
        return True
    else:
        rec = records_by_id[uid]
        rec.in_participant_directory = True
        if username and not rec.username:
            rec.username = username
        if display_name and rec.display_name.startswith("User "):
            rec.display_name = display_name
        if rec.total_messages_observed > 0:
            rec.source_method = "directory_and_messages"
        return False


def _extract_sender_user_id(msg: Any) -> Optional[int]:
    """
    Extracts the genuine Telegram user_id of a message author if and only if
    the message was sent by an individual user (PeerUser).
    Returns None for service messages, channel posts (PeerChannel), or anonymous group posts (PeerChat).
    """
    # Skip service messages (joins, pins, title changes, etc.)
    if type(msg).__name__ == "MessageService" or getattr(msg, "action", None) is not None:
        return None

    from_id_obj = getattr(msg, "from_id", None)
    if from_id_obj is not None:
        uid = getattr(from_id_obj, "user_id", None)
        if uid is not None:
            uid_int = int(uid)
            return uid_int if uid_int > 0 else None
        # If from_id is PeerChannel or PeerChat (no user_id), do not attribute to a user
        if hasattr(from_id_obj, "channel_id") or hasattr(from_id_obj, "chat_id"):
            return None

    # Fallback for simplified message objects only when post=False (not a channel broadcast post)
    if getattr(msg, "post", False):
        return None

    sender_id = getattr(msg, "sender_id", None)
    if sender_id is not None and int(sender_id) > 0:
        return int(sender_id)

    return None


async def extract_community_data(
    client: TelegramClient,
    group_input: str,
    message_limit: int = 2000,
    participant_page_size: int = 200,
    message_page_size: int = 200,
    max_floodwait_seconds: int = 300,
    max_retries: int = 4,
    enable_prefix_search: bool = False,
    cancel_event: Optional[asyncio.Event] = None,
    progress_callback: Optional[Callable[[str], Any]] = None,
    return_partial_on_cancel: bool = False,
) -> Tuple[Dict[str, Any], List[MemberActivityRecord]]:
    """
    Executes non-member participant directory and message-history extraction without joining the target group.
    Returns (metadata, list_of_MemberActivityRecord).
    """
    started_at_iso = datetime.now(timezone.utc).isoformat()
    safe_client = NonJoiningClientWrapper(client)
    handle = validate_and_normalize_group_link(group_input)

    async def notify(stage: str, msg: str) -> None:
        logger.info("[%s] %s", stage, redact_secrets(msg))
        if progress_callback:
            res = progress_callback(f"[{stage}] {redact_secrets(msg)}")
            if asyncio.iscoroutine(res):
                await res

    await notify("RESOLVING_GROUP", f"Resolving public entity @{handle} without joining...")

    try:
        entity = await call_with_floodwait_retry(
            f"get_entity(@{handle})",
            lambda: safe_client.get_entity(handle),
            max_retries=max_retries,
            max_floodwait_seconds=max_floodwait_seconds,
            cancel_event=cancel_event,
        )
        # Handle ResolvedPeer wrapper if returned by custom clients
        if hasattr(entity, "chats") and getattr(entity, "chats", None):
            entity = entity.chats[0]
    except (UsernameInvalidError, UsernameNotOccupiedError, ValueError) as exc:
        exc_cls, safe_msg = unwrap_rpc_exception(exc)
        logger.warning(
            "[USERNAME_RESOLUTION_FAILED] target=@%s | exception_class=%s | safe_message=%s",
            handle,
            exc_cls,
            safe_msg,
        )
        raise InvalidPublicLinkError(
            f"Public Telegram group '@{handle}' could not be resolved ({exc_cls}: {safe_msg}).",
            rpc_exception_class=exc_cls,
            rpc_safe_message=safe_msg,
            diagnostic_status="USERNAME_NOT_FOUND",
        ) from exc
    except ChannelPrivateError as exc:
        exc_cls, safe_msg = unwrap_rpc_exception(exc)
        logger.warning(
            "[USERNAME_RESOLUTION_RESTRICTED] target=@%s | exception_class=%s | safe_message=%s",
            handle,
            exc_cls,
            safe_msg,
        )
        perm_err = PermissionError(
            f"Group '@{handle}' is private or inaccessible without membership ({exc_cls}: {safe_msg}). "
            "In accordance with Strict Rule #1, TelePulse will NOT automatically join the group."
        )
        setattr(perm_err, "rpc_exception_class", exc_cls)
        setattr(perm_err, "rpc_safe_message", safe_msg)
        setattr(perm_err, "diagnostic_status", "RESTRICTED")
        raise perm_err from exc
    except RPCError as exc:
        exc_cls, safe_msg = unwrap_rpc_exception(exc)
        logger.warning(
            "[USERNAME_RESOLUTION_RPC_ERROR] target=@%s | exception_class=%s | safe_message=%s",
            handle,
            exc_cls,
            safe_msg,
        )
        rpc_wrap = RuntimeError(f"Telegram RPC error resolving '@{handle}' ({exc_cls}: {safe_msg}).")
        setattr(rpc_wrap, "rpc_exception_class", exc_cls)
        setattr(rpc_wrap, "rpc_safe_message", safe_msg)
        setattr(rpc_wrap, "diagnostic_status", "FAILED")
        raise rpc_wrap from exc

    group_id = int(getattr(entity, "id", 0))
    group_title = str(getattr(entity, "title", handle))
    reported_participants_count = getattr(entity, "participants_count", None)

    is_megagroup = bool(getattr(entity, "megagroup", False))
    is_broadcast = bool(getattr(entity, "broadcast", False))
    if is_megagroup:
        entity_type = "SUPERGROUP"
    elif is_broadcast:
        entity_type = "CHANNEL"
    else:
        entity_type = str(getattr(entity, "type", "SUPERGROUP")).upper()

    # Determine whether the authorized account is already a member or confirmed non-member
    entity_left = getattr(entity, "left", None)
    entity_creator = bool(getattr(entity, "creator", False))
    if entity_creator or entity_left is False:
        already_member = True
        non_member_access_confirmed = False
    else:
        already_member = False
        non_member_access_confirmed = True

    logger.info(
        "[USERNAME_RESOLVED] target=@%s | succeeded=True | group_id=%d | entity_type=%s | title=%s | non_member=%s",
        handle,
        group_id,
        entity_type,
        group_title,
        non_member_access_confirmed,
    )

    records_by_id: Dict[int, MemberActivityRecord] = {}
    directory_api_restriction: Optional[str] = None
    directory_rpc_exception_class: Optional[str] = None
    directory_rpc_safe_message: Optional[str] = None
    admin_rpc_exception_class: Optional[str] = None
    admin_rpc_safe_message: Optional[str] = None
    history_api_restriction: Optional[str] = None
    history_rpc_exception_class: Optional[str] = None
    history_rpc_safe_message: Optional[str] = None
    all_rpc_exceptions: List[Dict[str, str]] = []

    admins_retrieved = 0
    regular_members_retrieved = 0
    directory_count = 0
    directory_pages_fetched = 0
    directory_reached_end = False
    recent_succeeded = False
    admins_succeeded = False

    messages_scanned = 0
    channel_posts_skipped = 0
    service_messages_skipped = 0
    history_pages_fetched = 0
    history_reached_end = False
    unique_message_authors: Set[int] = set()
    oldest_message_dt: Optional[datetime] = None
    newest_message_dt: Optional[datetime] = None
    interrupted = False

    def _build_metadata(final_stage: str) -> Dict[str, Any]:
        if recent_succeeded and directory_reached_end and (
            reported_participants_count is None or directory_count >= int(reported_participants_count) * 0.9
        ):
            dir_status = "COMPLETE_DIRECTORY_RETRIEVED"
        elif recent_succeeded:
            dir_status = "PARTIAL_REGULAR_AND_ADMINS_RETRIEVED"
        elif admins_succeeded and directory_api_restriction:
            dir_status = f"PARTIAL_ADMINS_ONLY ({directory_api_restriction})"
        elif admins_succeeded:
            dir_status = "PARTIAL_ADMINS_ONLY"
        elif directory_api_restriction:
            dir_status = f"RESTRICTED_BY_TELEGRAM ({directory_api_restriction})"
        else:
            dir_status = "EMPTY_OR_UNAVAILABLE"

        if history_api_restriction and messages_scanned == 0:
            hist_status = f"RESTRICTED_BY_TELEGRAM ({history_api_restriction})"
        elif history_api_restriction:
            hist_status = f"PARTIAL_HISTORY ({history_api_restriction})"
        elif messages_scanned > 0 and len(unique_message_authors) > 0:
            hist_status = "ACCESSIBLE_WITHOUT_JOINING"
        elif messages_scanned > 0 and channel_posts_skipped > 0:
            hist_status = f"CHANNEL_POSTS_ONLY ({messages_scanned} scanned, {channel_posts_skipped} broadcast posts without individual user IDs)"
        elif messages_scanned > 0:
            hist_status = f"SCANNED_NO_USER_SENDERS ({messages_scanned} messages scanned)"
        else:
            hist_status = "NO_PUBLIC_USER_MESSAGES_FOUND"

        coverage_hours = 0.0
        if oldest_message_dt and newest_message_dt and newest_message_dt >= oldest_message_dt:
            coverage_hours = round((newest_message_dt - oldest_message_dt).total_seconds() / 3600.0, 2)

        if interrupted:
            completeness = (
                "INTERRUPTED_PARTIAL_EXTRACTION: Extraction was cancelled before completion; "
                "returned records represent a partial snapshot."
            )
            job_status = "CANCELLED"
        elif dir_status == "COMPLETE_DIRECTORY_RETRIEVED" and not history_api_restriction and len(records_by_id) > 0:
            completeness = (
                f"DIRECTORY_AND_OBSERVED_MESSAGES: Retrieved {directory_count} directory members and scanned "
                f"{messages_scanned} messages ({len(unique_message_authors)} unique message authors)."
            )
            job_status = "COMPLETED"
        elif recent_succeeded and len(records_by_id) > 0:
            completeness = (
                f"PARTIAL_OR_SAMPLED_DIRECTORY: Retrieved {directory_count} directory participants "
                f"({admins_retrieved} admins, {regular_members_retrieved} regular members) and {len(unique_message_authors)} "
                f"message authors across {messages_scanned} messages."
            )
            job_status = "PARTIAL" if directory_api_restriction or history_api_restriction else "COMPLETED"
        elif len(records_by_id) > 0:
            completeness = (
                f"INCOMPLETE_MEMBERSHIP_FALLBACK: Full participant directory restricted by Telegram "
                f"({directory_api_restriction or 'non-admin scope'}). Results contain {admins_retrieved} visible "
                f"administrators and {len(unique_message_authors)} observed message authors across {messages_scanned} "
                "messages — NOT complete group membership."
            )
            job_status = "PARTIAL"
        elif directory_api_restriction or history_api_restriction:
            completeness = (
                f"RESTRICTED_NO_RECORDS: Telegram restricted access (Directory: {directory_api_restriction or '0 records'}, "
                f"History: {history_api_restriction or '0 user messages'}) resulting in 0 extractable user records."
            )
            job_status = "RESTRICTED"
        else:
            completeness = (
                f"NO_USER_RECORDS_OBSERVED: Resolved {entity_type} '{group_title}' (ID {group_id}) and scanned "
                f"{messages_scanned} messages ({channel_posts_skipped} broadcast channel posts, "
                f"{service_messages_skipped} service messages) with no Telegram API restrictions, "
                "but 0 individual non-bot user accounts were exposed."
            )
            job_status = "NO_USER_RECORDS"

        primary_rpc_cls = (
            directory_rpc_exception_class
            or history_rpc_exception_class
            or admin_rpc_exception_class
        )
        primary_rpc_msg = (
            directory_rpc_safe_message
            or history_rpc_safe_message
            or admin_rpc_safe_message
        )

        return {
            "group_id": str(group_id),
            "group_id_num": group_id,
            "group_name": group_title,
            "handle": f"@{handle}",
            "entity_type": entity_type,
            "joined_target_group": False,
            "already_member_of_group": already_member,
            "non_member_access_confirmed": non_member_access_confirmed,
            "reported_total_members": reported_participants_count,
            "participant_directory_status": dir_status,
            "directory_status": dir_status,
            "message_history_status": hist_status,
            "directory_api_restriction": directory_api_restriction,
            "directory_api_error": directory_api_restriction,
            "directory_rpc_exception_class": directory_rpc_exception_class,
            "directory_rpc_safe_message": directory_rpc_safe_message,
            "admin_rpc_exception_class": admin_rpc_exception_class,
            "admin_rpc_safe_message": admin_rpc_safe_message,
            "history_api_restriction": history_api_restriction,
            "history_api_error": history_api_restriction,
            "history_rpc_exception_class": history_rpc_exception_class,
            "history_rpc_safe_message": history_rpc_safe_message,
            "rpc_exception_class": primary_rpc_cls,
            "rpc_safe_error_message": primary_rpc_msg,
            "all_rpc_exceptions": all_rpc_exceptions,
            "admins_retrieved": admins_retrieved,
            "regular_members_retrieved": regular_members_retrieved,
            "directory_participants_retrieved": directory_count,
            "messages_scanned": messages_scanned,
            "channel_posts_skipped": channel_posts_skipped,
            "service_messages_skipped": service_messages_skipped,
            "unique_message_authors_observed": len(unique_message_authors),
            "total_unique_records": len(records_by_id),
            "completeness_classification": completeness,
            "pagination_details": {
                "directory_pages_fetched": directory_pages_fetched,
                "directory_reached_end": directory_reached_end,
                "history_pages_fetched": history_pages_fetched,
                "history_reached_end": history_reached_end,
                "oldest_message_utc": oldest_message_dt.isoformat() if oldest_message_dt else None,
                "newest_message_utc": newest_message_dt.isoformat() if newest_message_dt else None,
                "history_coverage_hours": coverage_hours,
                "message_scan_limit": message_limit,
            },
            "interrupted": interrupted,
            "job_status": job_status,
            "lifecycle_stage": final_stage,
            "extraction_started_at": started_at_iso,
            "extracted_at": datetime.now(timezone.utc).isoformat(),
        }

    try:
        # Stage B1: Non-Member Administrator Retrieval (ChannelParticipantsAdmins)
        await notify("EXTRACTING_DIRECTORY", f"Querying administrators for '{group_title}' (ID {group_id}) without joining...")
        try:
            admin_req = GetParticipantsRequest(
                channel=entity,
                filter=ChannelParticipantsAdmins(),
                offset=0,
                limit=participant_page_size,
                hash=0,
            )
            admin_res = await call_with_floodwait_retry(
                "GetParticipantsRequest(ChannelParticipantsAdmins)",
                lambda: safe_client(admin_req),
                max_retries=max_retries,
                max_floodwait_seconds=max_floodwait_seconds,
                cancel_event=cancel_event,
                request_to_check=admin_req,
            )
            admins_succeeded = True
            directory_pages_fetched += 1
            if reported_participants_count is None and getattr(admin_res, "count", None) is not None:
                reported_participants_count = int(getattr(admin_res, "count"))
            for u in getattr(admin_res, "users", []) or []:
                if _ingest_user_entity(u, records_by_id, group_id, group_title):
                    admins_retrieved += 1
                    directory_count += 1
            logger.info(
                "[DIRECTORY_ADMINS_RESULT] target=@%s | succeeded=True | admins_retrieved=%d",
                handle,
                admins_retrieved,
            )
        except (RPCError, TypeError, ValueError) as admin_err:
            exc_cls, safe_msg = unwrap_rpc_exception(admin_err)
            admin_rpc_exception_class = exc_cls
            admin_rpc_safe_message = safe_msg
            all_rpc_exceptions.append(
                {
                    "stage": "participant_directory_admins",
                    "exception_class": exc_cls,
                    "safe_message": safe_msg,
                }
            )
            logger.info(
                "[DIRECTORY_ADMINS_RESULT] target=@%s | succeeded=False | exception_class=%s | safe_message=%s",
                handle,
                exc_cls,
                safe_msg,
            )

        # Stage B2: Non-Member Regular Participant Directory Pagination (ChannelParticipantsRecent)
        await notify("EXTRACTING_DIRECTORY", f"Paginating recent participant directory for '{group_title}'...")
        offset = 0
        max_directory_members = 10000

        while offset < max_directory_members:
            if cancel_event and cancel_event.is_set():
                raise ExtractionCancelledError("Extraction cancelled during participant directory pagination.")

            try:
                recent_req = GetParticipantsRequest(
                    channel=entity,
                    filter=ChannelParticipantsRecent(),
                    offset=offset,
                    limit=participant_page_size,
                    hash=0,
                )
                result = await call_with_floodwait_retry(
                    f"GetParticipantsRequest(ChannelParticipantsRecent, offset={offset})",
                    lambda req=recent_req: safe_client(req),
                    max_retries=max_retries,
                    max_floodwait_seconds=max_floodwait_seconds,
                    cancel_event=cancel_event,
                    request_to_check=recent_req,
                )
                recent_succeeded = True
                directory_pages_fetched += 1
                if reported_participants_count is None and getattr(result, "count", None) is not None:
                    reported_participants_count = int(getattr(result, "count"))
            except ChatAdminRequiredError as err:
                exc_cls, safe_msg = unwrap_rpc_exception(err)
                directory_rpc_exception_class = exc_cls
                directory_rpc_safe_message = safe_msg
                directory_api_restriction = f"{exc_cls}: {safe_msg}"
                all_rpc_exceptions.append(
                    {
                        "stage": "participant_directory_recent",
                        "exception_class": exc_cls,
                        "safe_message": safe_msg,
                    }
                )
                logger.info(
                    "[DIRECTORY_RECENT_RESTRICTED] target=@%s | exception_class=%s | safe_message=%s",
                    handle,
                    exc_cls,
                    safe_msg,
                )
                break
            except (ChannelPrivateError, UserNotParticipantError) as err:
                exc_cls, safe_msg = unwrap_rpc_exception(err)
                directory_rpc_exception_class = exc_cls
                directory_rpc_safe_message = safe_msg
                directory_api_restriction = f"{exc_cls}: {safe_msg}"
                all_rpc_exceptions.append(
                    {
                        "stage": "participant_directory_recent",
                        "exception_class": exc_cls,
                        "safe_message": safe_msg,
                    }
                )
                logger.info(
                    "[DIRECTORY_RECENT_RESTRICTED] target=@%s | exception_class=%s | safe_message=%s",
                    handle,
                    exc_cls,
                    safe_msg,
                )
                break
            except (RPCError, TypeError, ValueError) as rpc_err:
                exc_cls, safe_msg = unwrap_rpc_exception(rpc_err)
                directory_rpc_exception_class = exc_cls
                directory_rpc_safe_message = safe_msg
                directory_api_restriction = f"{exc_cls}: {safe_msg}"
                all_rpc_exceptions.append(
                    {
                        "stage": "participant_directory_recent",
                        "exception_class": exc_cls,
                        "safe_message": safe_msg,
                    }
                )
                logger.warning(
                    "[DIRECTORY_RECENT_ERROR] target=@%s | exception_class=%s | safe_message=%s",
                    handle,
                    exc_cls,
                    safe_msg,
                )
                break

            users = getattr(result, "users", []) or []
            if not users:
                directory_reached_end = True
                break

            new_users_in_batch = 0
            for user in users:
                if _ingest_user_entity(user, records_by_id, group_id, group_title):
                    regular_members_retrieved += 1
                    directory_count += 1
                    new_users_in_batch += 1

            participants_items = getattr(result, "participants", None)
            step_size = len(participants_items) if participants_items is not None else len(users)
            if step_size <= 0:
                directory_reached_end = True
                break

            offset += step_size
            if len(users) < participant_page_size and new_users_in_batch == 0:
                directory_reached_end = True
                break
            if len(users) < participant_page_size and participants_items is None:
                directory_reached_end = True
                break
            await _sleep_with_cancel(0.25, cancel_event)

        # Optional Prefix Expansion (ChannelParticipantsSearch) with deduplication by user_id
        if enable_prefix_search and recent_succeeded:
            for prefix in "abcdefghijklmnopqrstuvwxyz0123456789":
                if cancel_event and cancel_event.is_set():
                    raise ExtractionCancelledError("Extraction cancelled during prefix search.")
                try:
                    search_req = GetParticipantsRequest(
                        channel=entity,
                        filter=ChannelParticipantsSearch(prefix),
                        offset=0,
                        limit=participant_page_size,
                        hash=0,
                    )
                    s_res = await call_with_floodwait_retry(
                        f"GetParticipantsRequest(Search='{prefix}')",
                        lambda req=search_req: safe_client(req),
                        max_retries=max_retries,
                        max_floodwait_seconds=max_floodwait_seconds,
                        cancel_event=cancel_event,
                        request_to_check=search_req,
                    )
                    directory_pages_fetched += 1
                    for u in getattr(s_res, "users", []) or []:
                        if _ingest_user_entity(u, records_by_id, group_id, group_title):
                            regular_members_retrieved += 1
                            directory_count += 1
                    await _sleep_with_cancel(0.2, cancel_event)
                except (RPCError, TypeError, ValueError):
                    break

        logger.info(
            "[DIRECTORY_SUMMARY] target=@%s | recent_succeeded=%s | admins_retrieved=%d | regular_members_retrieved=%d | total_directory_records=%d | pages=%d | restriction=%s",
            handle,
            recent_succeeded,
            admins_retrieved,
            regular_members_retrieved,
            directory_count,
            directory_pages_fetched,
            directory_api_restriction or "NONE",
        )

        # Stage C: Non-Member Public Message-History Pagination (GetHistoryRequest)
        await notify(
            "SCANNING_HISTORY",
            f"Scanning up to {message_limit} messages from @{handle} without joining...",
        )

        offset_id = 0
        seen_message_ids: Set[int] = set()

        while messages_scanned < message_limit:
            if cancel_event and cancel_event.is_set():
                raise ExtractionCancelledError("Extraction cancelled during message history pagination.")

            batch_limit = min(message_page_size, message_limit - messages_scanned)
            try:
                hist_req = GetHistoryRequest(
                    peer=entity,
                    offset_id=offset_id,
                    offset_date=None,
                    add_offset=0,
                    limit=batch_limit,
                    max_id=0,
                    min_id=0,
                    hash=0,
                )
                history = await call_with_floodwait_retry(
                    f"GetHistoryRequest(offset_id={offset_id})",
                    lambda req=hist_req: safe_client(req),
                    max_retries=max_retries,
                    max_floodwait_seconds=max_floodwait_seconds,
                    cancel_event=cancel_event,
                    request_to_check=hist_req,
                )
                history_pages_fetched += 1
            except (ChannelPrivateError, UserNotParticipantError, ChatAdminRequiredError) as exc:
                exc_cls, safe_msg = unwrap_rpc_exception(exc)
                history_rpc_exception_class = exc_cls
                history_rpc_safe_message = safe_msg
                history_api_restriction = f"{exc_cls}: {safe_msg}"
                all_rpc_exceptions.append(
                    {
                        "stage": "message_history",
                        "exception_class": exc_cls,
                        "safe_message": safe_msg,
                    }
                )
                logger.warning(
                    "[MESSAGE_HISTORY_RESTRICTED] target=@%s | exception_class=%s | safe_message=%s",
                    handle,
                    exc_cls,
                    safe_msg,
                )
                break
            except (RPCError, TypeError, ValueError) as rpc_exc:
                exc_cls, safe_msg = unwrap_rpc_exception(rpc_exc)
                history_rpc_exception_class = exc_cls
                history_rpc_safe_message = safe_msg
                history_api_restriction = f"{exc_cls}: {safe_msg}"
                all_rpc_exceptions.append(
                    {
                        "stage": "message_history",
                        "exception_class": exc_cls,
                        "safe_message": safe_msg,
                    }
                )
                logger.warning(
                    "[MESSAGE_HISTORY_ERROR] target=@%s | exception_class=%s | safe_message=%s",
                    handle,
                    exc_cls,
                    safe_msg,
                )
                break

            batch_messages = getattr(history, "messages", []) or []
            batch_users = {
                int(u.id): u
                for u in (getattr(history, "users", []) or [])
                if getattr(u, "id", None) is not None
            }

            if not batch_messages:
                history_reached_end = True
                break

            min_batch_msg_id: Optional[int] = None
            new_messages_in_page = 0

            for msg in batch_messages:
                raw_mid = getattr(msg, "id", 0)
                msg_id = int(raw_mid) if raw_mid is not None else 0
                if msg_id <= 0 or msg_id in seen_message_ids:
                    continue

                seen_message_ids.add(msg_id)
                new_messages_in_page += 1
                messages_scanned += 1
                if min_batch_msg_id is None or msg_id < min_batch_msg_id:
                    min_batch_msg_id = msg_id

                msg_date: Optional[datetime] = getattr(msg, "date", None)
                if isinstance(msg_date, datetime):
                    if msg_date.tzinfo is None:
                        msg_date = msg_date.replace(tzinfo=timezone.utc)
                    if oldest_message_dt is None or msg_date < oldest_message_dt:
                        oldest_message_dt = msg_date
                    if newest_message_dt is None or msg_date > newest_message_dt:
                        newest_message_dt = msg_date
                else:
                    continue

                if type(msg).__name__ == "MessageService" or getattr(msg, "action", None) is not None:
                    service_messages_skipped += 1
                    continue

                uid = _extract_sender_user_id(msg)
                if uid is None or uid <= 0:
                    channel_posts_skipped += 1
                    continue

                sender = batch_users.get(uid) or getattr(msg, "sender", None)
                if sender and (getattr(sender, "bot", False) or getattr(sender, "deleted", False)):
                    continue

                unique_message_authors.add(uid)
                first_name = getattr(sender, "first_name", "") or "" if sender else ""
                last_name = getattr(sender, "last_name", "") or "" if sender else ""
                display_name = f"{first_name} {last_name}".strip() or f"User {uid}"
                raw_uname = getattr(sender, "username", None) if sender else None
                username = f"@{raw_uname.lstrip('@')}" if raw_uname else None

                if uid in records_by_id:
                    rec = records_by_id[uid]
                    rec.total_messages_observed += 1
                    if username and not rec.username:
                        rec.username = username
                    if display_name and rec.display_name.startswith("User "):
                        rec.display_name = display_name
                    if rec.first_observed_message_at is None or msg_date < rec.first_observed_message_at:
                        rec.first_observed_message_at = msg_date
                    if rec.last_observed_message_at is None or msg_date > rec.last_observed_message_at:
                        rec.last_observed_message_at = msg_date
                    if rec.in_participant_directory:
                        rec.source_method = "directory_and_messages"
                else:
                    records_by_id[uid] = MemberActivityRecord(
                        user_id=uid,
                        username=username,
                        display_name=display_name,
                        group_id=group_id,
                        group_name=group_title,
                        first_observed_message_at=msg_date,
                        last_observed_message_at=msg_date,
                        total_messages_observed=1,
                        in_participant_directory=False,
                        source_method="messages_only",
                    )

            if cancel_event and cancel_event.is_set():
                raise ExtractionCancelledError("Extraction cancelled during message history pagination.")

            # Advance offset_id strictly to the lowest message ID in the batch.
            # Note: Telegram MTProto caps GetHistoryRequest responses at <=100 messages even when batch_limit=200,
            # so we continue paginating until batch_messages is empty, min_batch_msg_id <= 1, or message_limit is reached.
            if (
                min_batch_msg_id is None
                or new_messages_in_page == 0
                or min_batch_msg_id == offset_id
                or min_batch_msg_id <= 1
            ):
                history_reached_end = True
                break
            offset_id = min_batch_msg_id

            await _sleep_with_cancel(0.25, cancel_event)

        if cancel_event and cancel_event.is_set():
            raise ExtractionCancelledError("Extraction cancelled before completion.")

    except ExtractionCancelledError as cancel_exc:
        interrupted = True
        partial_meta = _build_metadata("CANCELLED")
        partial_list = list(records_by_id.values())
        if return_partial_on_cancel:
            return partial_meta, partial_list
        raise ExtractionCancelledError(
            str(cancel_exc),
            partial_metadata=partial_meta,
            partial_records=partial_list,
        ) from cancel_exc

    metadata = _build_metadata("COMPLETED")
    logger.info(
        "[MESSAGE_HISTORY_SUMMARY] target=@%s | status=%s | messages_scanned=%d | unique_authors=%d | channel_posts_skipped=%d | service_msgs_skipped=%d | pages=%d | restriction=%s",
        handle,
        metadata["message_history_status"],
        messages_scanned,
        len(unique_message_authors),
        channel_posts_skipped,
        service_messages_skipped,
        history_pages_fetched,
        history_api_restriction or "NONE",
    )
    await notify(
        "MERGING_RECORDS",
        f"Finalized {len(records_by_id)} unique member/author records (job_status={metadata['job_status']}).",
    )
    return metadata, list(records_by_id.values())
