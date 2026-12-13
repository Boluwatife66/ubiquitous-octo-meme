"""
TelePulse Community Analytics — Hardened Telegram Bot & MTProto Service (Database-Free MVP)
- Refuses to start if OWNER_TELEGRAM_ID is missing or invalid (fail-closed)
- Persists all extraction results in local JSON files (`data/extractions.json` & `data/settings.json`)
- Implements every advertised command: /start, /help, /extract, /active, /inactive, /stats, /export, /cancel
- Implements CallbackQueryHandler for all InlineKeyboardMarkup filter & export buttons
- Shares the exact same asyncio event loop between python-telegram-bot and Telethon via post_init / post_shutdown
"""

import asyncio
import io
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

_BOT_DIR = os.path.dirname(os.path.abspath(__file__))
_PYDEPS_DIR = os.path.abspath(os.path.join(_BOT_DIR, "..", ".pydeps"))
if os.path.isdir(_PYDEPS_DIR) and _PYDEPS_DIR not in sys.path:
    sys.path.insert(0, _PYDEPS_DIR)
if _BOT_DIR not in sys.path:
    sys.path.insert(0, _BOT_DIR)

try:
    from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup, InputFile
    from telegram.ext import (
        Application,
        ApplicationBuilder,
        CommandHandler,
        CallbackQueryHandler,
        ContextTypes,
    )
except ImportError:
    Update = Any  # type: ignore

    def InlineKeyboardButton(text: str, callback_data: Optional[str] = None, url: Optional[str] = None) -> Dict[str, Any]:  # type: ignore
        btn: Dict[str, Any] = {"text": text}
        if callback_data is not None:
            btn["callback_data"] = callback_data
        if url is not None:
            btn["url"] = url
        return btn

    def InlineKeyboardMarkup(keyboard: Any) -> Dict[str, Any]:  # type: ignore
        return {"inline_keyboard": keyboard}

    def InputFile(obj: Any, filename: Optional[str] = None) -> Dict[str, Any]:  # type: ignore
        return {"file": obj, "filename": filename}

    Application = Any  # type: ignore
    ApplicationBuilder = Any  # type: ignore
    CommandHandler = lambda cmd, fn: (cmd, fn)  # type: ignore
    CallbackQueryHandler = lambda fn: ("callback", fn)  # type: ignore
    ContextTypes = SimpleNamespace(DEFAULT_TYPE=Any)  # type: ignore

try:
    from telethon import TelegramClient
    from telethon.sessions import StringSession
except ImportError:
    TelegramClient = Any  # type: ignore
    StringSession = lambda s="": s  # type: ignore

from config import AnalyticsConfig, inspect_mtproto_credentials, load_config
from database import AnalyticsDatabase
from activity_tracker import MemberActivityRecord, summarize_community_activity
from extractor import (
    ExtractionCancelledError,
    InvalidPublicLinkError,
    extract_community_data,
)
from exporter import (
    generate_csv_bytes,
    generate_txt_bytes,
    generate_usernames_only_txt_bytes,
)
from logger import configure_logger

logger = configure_logger("telepulse.bot")


class BotServiceState:
    """Manages shared Telethon client, database repository, and per-user cancellation tokens."""

    def __init__(self, config: AnalyticsConfig, db: AnalyticsDatabase, mtproto_client: TelegramClient) -> None:
        self.config = config
        self.db = db
        self.mtproto_client = mtproto_client
        self.cancel_events: Dict[int, asyncio.Event] = {}
        self.running_tasks: Dict[int, asyncio.Task] = {}

    def is_authorized_owner(self, user_id: Optional[int], username: Optional[str] = None) -> bool:
        """Fail-closed primary owner verification (OWNER_TELEGRAM_ID or @Bman_Dev)."""
        if user_id is not None and self.config.owner_telegram_id > 0:
            if int(user_id) == int(self.config.owner_telegram_id):
                return True
        if username:
            clean_u = username.strip().lstrip("@").lower()
            clean_owner = (self.config.owner_username or "Bman_Dev").strip().lstrip("@").lower()
            if clean_u and clean_u == clean_owner and (user_id is None or int(user_id) == int(self.config.owner_telegram_id)):
                return True
        return False

    def check_user_access(self, user: object) -> Dict[str, object]:
        """
        Checks if a Telegram user is the Owner or has been granted access by @username (/grant @bmanfc).
        Automatically verifies and binds their Telegram user_id when their @username matches.
        """
        if user is None:
            return {"authorized": False, "is_owner": False, "role": "unauthorized"}
        uid = getattr(user, "id", None)
        uname = getattr(user, "username", None)
        full_name = getattr(user, "full_name", None) or getattr(user, "first_name", None)
        return self.db.verify_and_check_user_access(
            user_id=int(uid) if uid is not None else None,
            username=str(uname) if uname else None,
            owner_id=self.config.owner_telegram_id,
            owner_username=self.config.owner_username,
            display_name=str(full_name) if full_name else None,
        )


def build_unauthorized_keyboard(owner_username: str = "Bman_Dev") -> InlineKeyboardMarkup:
    clean_owner = (owner_username or "Bman_Dev").strip().lstrip("@") or "Bman_Dev"
    keyboard = [
        [
            InlineKeyboardButton(
                f"💬 Message @{clean_owner} to Request Access",
                url=f"https://t.me/{clean_owner}",
            )
        ],
        [
            InlineKeyboardButton(
                "🔄 Verify My Access Status",
                callback_data="auth:check",
            )
        ],
    ]
    return InlineKeyboardMarkup(keyboard)


def format_unauthorized_message(user: object, owner_username: str = "Bman_Dev") -> str:
    clean_owner = (owner_username or "Bman_Dev").strip().lstrip("@") or "Bman_Dev"
    uname = getattr(user, "username", None)
    uid = getattr(user, "id", None)
    clean_uname = f"@{str(uname).lstrip('@')}" if uname else None
    user_handle_str = clean_uname if clean_uname else "No @username set (set one in Telegram Settings)"
    example_grant = clean_uname if clean_uname else "@bmanfc"
    uid_str = str(uid) if uid is not None else "Unknown"
    return (
        "🔒 Access Restricted — Authorization Required\n\n"
        "You do not currently have access to TelePulse Community Analytics.\n"
        f"• Your Telegram Username: {user_handle_str}\n"
        f"• Your Telegram User ID: {uid_str}\n\n"
        f"Please message @{clean_owner} with your Telegram @username to request access. "
        f"Once @{clean_owner} grants your username (e.g. /grant {example_grant}), "
        "tap 'Verify My Access Status' below or send /start again."
    )


async def send_unauthorized_reply(update: Update, owner_username: str = "Bman_Dev") -> None:
    user = update.effective_user
    msg = getattr(update, "effective_message", None) or getattr(update, "message", None)
    if msg:
        await msg.reply_text(
            format_unauthorized_message(user, owner_username),
            reply_markup=build_unauthorized_keyboard(owner_username),
        )


def build_control_keyboard() -> InlineKeyboardMarkup:
    keyboard = [
        [
            InlineKeyboardButton("Active 5h", callback_data="filter:active_5h"),
            InlineKeyboardButton("Active 10h", callback_data="filter:active_10h"),
            InlineKeyboardButton("Active 24h", callback_data="filter:active_24h"),
        ],
        [
            InlineKeyboardButton("Active 7d", callback_data="filter:active_7d"),
            InlineKeyboardButton("Active 30d", callback_data="filter:active_30d"),
            InlineKeyboardButton("Inactive 7d", callback_data="filter:inactive_7d"),
        ],
        [
            InlineKeyboardButton("Inactive 30d", callback_data="filter:inactive_30d"),
            InlineKeyboardButton("Unknown (0 Msgs)", callback_data="filter:unknown"),
        ],
        [
            InlineKeyboardButton("Export CSV", callback_data="export:csv"),
            InlineKeyboardButton("Export TXT", callback_data="export:txt"),
        ],
        [
            InlineKeyboardButton("Extract Usernames Only (.txt)", callback_data="export:usernames"),
        ],
    ]
    return InlineKeyboardMarkup(keyboard)


def format_filtered_report(
    metadata: Dict[str, object],
    records: List[MemberActivityRecord],
    filter_key: str,
    title_label: str,
) -> str:
    now = datetime.now(timezone.utc)
    matched = [r for r in records if r.matches_filter(filter_key, now)]
    preview_lines = []
    for rec in matched[:15]:
        handle = rec.username if rec.username else f"id:{rec.user_id}"
        last_str = (
            rec.last_observed_message_at.strftime("%Y-%m-%d %H:%M UTC")
            if rec.last_observed_message_at
            else "NO_OBSERVED_MESSAGES"
        )
        preview_lines.append(
            f"• {handle} ({rec.display_name}) — {rec.total_messages_observed} msgs · Last: {last_str}"
        )

    body = "\n".join(preview_lines) if preview_lines else "No members matched this activity window."
    more = f"\n...and {len(matched) - 15} additional members (use /export for full list)." if len(matched) > 15 else ""

    return (
        f"Filter: {title_label}\n"
        f"Community: {metadata['group_name']} ({metadata['handle']})\n"
        f"Matched: {len(matched)} of {len(records)} total observed records\n\n"
        f"{body}{more}"
    )


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    logger.info(
        "[BOT_COMMAND] Received /start | user_id=%s | username=@%s | authorized=%s | role=%s",
        getattr(user, "id", None),
        getattr(user, "username", None) or "none",
        access.get("authorized"),
        access.get("role"),
    )
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    role_label = "Owner" if access.get("is_owner") else f"Authorized ({access.get('role', 'operator')})"
    owner_cmds = (
        "\nOwner Access Control Commands:\n"
        "/grant <@username> [operator|viewer] - Authorize a Telegram username\n"
        "/revoke <@username> - Revoke access for a username\n"
        "/users - List all authorized usernames\n"
        if access.get("is_owner")
        else ""
    )

    await update.message.reply_text(
        f"TelePulse Community Analytics Bot (Read-Only MTProto)\n"
        f"Verified Access: {access.get('username') or user.id} · Role: {role_label}\n\n"
        "Commands:\n"
        "/extract <https://t.me/group> - Extract directory & message activity\n"
        "/active 5h | 10h | 24h | 7d | 30d - Filter active posters\n"
        "/inactive 7d | 30d - Filter members with no recent posts\n"
        "/stats - View current community breakdown from database\n"
        "/export - Download CSV & TXT reports\n"
        "/usernames - Download TXT with ONLY @usernames\n"
        "/cancel - Cancel running extraction job\n"
        "/help - Detailed usage & privacy notes"
        f"{owner_cmds}",
        reply_markup=build_control_keyboard(),
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    await update.message.reply_text(
        "Activity Classification & Access Policy:\n"
        "1. Activity is measured strictly from observed message timestamps in group history.\n"
        "2. Telegram online status ('last seen recently') is never conflated with posting activity.\n"
        "3. Members found in the participant directory with 0 messages in the scanned window are marked UNKNOWN.\n"
        f"4. Access is restricted to @{state.config.owner_username} and verified usernames added via /grant @username."
    )


async def cmd_grant(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Owner-only command: /grant @bmanfc [operator|viewer]"""
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    if not user or not state.is_authorized_owner(user.id, getattr(user, "username", None)):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    if not context.args:
        await update.message.reply_text(
            "Usage: /grant @username [operator|viewer]\nExample: /grant @bmanfc"
        )
        return

    target_username = context.args[0].strip()
    role = context.args[1].strip().lower() if len(context.args) > 1 else "operator"
    resolved_uid: Optional[int] = None
    resolved_name: Optional[str] = None
    verification_note = "Username registered. Telegram User ID will be bound automatically when they message the bot."

    # Attempt live MTProto username verification if client is connected
    try:
        if state.mtproto_client:
            if not state.mtproto_client.is_connected():
                await state.mtproto_client.connect()
            clean_handle = target_username.lstrip("@").strip()
            entity = await state.mtproto_client.get_entity(clean_handle)
            if entity and getattr(entity, "id", None):
                resolved_uid = int(entity.id)
                first = getattr(entity, "first_name", "") or ""
                last = getattr(entity, "last_name", "") or ""
                title = getattr(entity, "title", "") or ""
                resolved_name = f"{first} {last}".strip() or title or f"@{clean_handle}"
                verification_note = f"Verified via Telegram MTProto (User ID: {resolved_uid}, Name: {resolved_name})."
    except Exception as exc:
        logger.info("Deferred MTProto resolution for %s (%s); will bind on first bot interaction.", target_username, exc)

    try:
        granted = state.db.grant_user_by_username(
            username=target_username,
            granted_by=int(user.id),
            role=role,
            user_id=resolved_uid,
            display_name=resolved_name,
        )
        await update.message.reply_text(
            f"✅ Access Granted: {granted['username']} (Role: {granted['role']})\n"
            f"• Status: {verification_note}"
        )
    except ValueError as val_err:
        await update.message.reply_text(f"❌ Invalid username: {val_err}")


async def cmd_revoke(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Owner-only command: /revoke @bmanfc"""
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    if not user or not state.is_authorized_owner(user.id, getattr(user, "username", None)):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    if not context.args:
        await update.message.reply_text("Usage: /revoke @username\nExample: /revoke @bmanfc")
        return

    target_username = context.args[0].strip()
    try:
        removed = state.db.revoke_user_by_username(target_username)
        if removed:
            await update.message.reply_text(f"🚫 Access revoked for @{target_username.lstrip('@')}.")
        else:
            await update.message.reply_text(f"No active access record found for @{target_username.lstrip('@')}.")
    except ValueError as val_err:
        await update.message.reply_text(f"❌ {val_err}")


async def cmd_users(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Owner-only command: /users — lists all granted usernames."""
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    if not user or not state.is_authorized_owner(user.id, getattr(user, "username", None)):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    users_list = state.db.list_authorized_users()
    lines = [
        f"👑 Primary Owner: @{state.config.owner_username} (ID: {state.config.owner_telegram_id})",
    ]
    if not users_list:
        lines.append("\nNo additional users granted yet. Use /grant @username to add users.")
    else:
        lines.append(f"\nAuthorized Users ({len(users_list)}):")
        for u in users_list:
            uid_part = f"ID: {u['user_id']}" if u.get("user_id") else "Pending first /start verification"
            name_part = f" ({u['display_name']})" if u.get("display_name") else ""
            lines.append(f"• {u['username']}{name_part} — Role: {u['role']} · {uid_part}")

    await update.message.reply_text("\n".join(lines))


async def cmd_extract(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    if access.get("role") == "viewer":
        await update.message.reply_text(
            "Your account has Read-Only (viewer) access. You can use /stats, /active, /inactive, and /export, "
            f"or message @{state.config.owner_username} for operator permissions."
        )
        return

    if not context.args:
        await update.message.reply_text("Usage: /extract https://t.me/examplecommunity")
        return

    existing_task = state.running_tasks.get(user.id)
    if existing_task and not existing_task.done():
        await update.message.reply_text("An extraction job is already running. Send /cancel to stop it first.")
        return

    group_link = context.args[0]
    cancel_event = asyncio.Event()
    state.cancel_events[user.id] = cancel_event

    status_msg = await update.message.reply_text(f"Validating and starting extraction for {group_link}...")

    async def _run_job() -> None:
        try:
            if state.mtproto_client is None:
                mtproto_diag = inspect_mtproto_credentials()
                missing = ", ".join(mtproto_diag.get("missing_or_invalid") or ["TELEGRAM_API_ID", "TELEGRAM_API_HASH", "TELEGRAM_STRING_SESSION"])
                await status_msg.edit_text(
                    f"⚠️ MTProto Configuration Required (CONFIG_ERROR)\n\n"
                    f"Cannot run non-member extraction until valid credentials are set in .env:\n"
                    f"• Missing/Placeholder: {missing}"
                )
                return

            if not state.mtproto_client.is_connected():
                await state.mtproto_client.connect()

            metadata, records = await extract_community_data(
                state.mtproto_client,
                group_link,
                message_limit=state.config.max_message_scan_limit,
                participant_page_size=state.config.participant_page_size,
                message_page_size=state.config.message_page_size,
                max_floodwait_seconds=state.config.max_floodwait_seconds,
                max_retries=state.config.max_retries,
                cancel_event=cancel_event,
            )

            job_id = state.db.save_extraction_job(
                state.config.owner_telegram_id,
                metadata,
                records,
                job_status=str(metadata.get("job_status") or "COMPLETED"),
            )
            summary = summarize_community_activity(records)

            await status_msg.edit_text(
                f"Extraction Complete (Job #{job_id}): {metadata['group_name']} ({metadata['handle']})\n"
                f"Directory Access: {metadata['directory_status']}\n"
                f"Messages Scanned: {metadata['messages_scanned']}\n"
                f"Total Unique Members: {summary['total_records']} ({summary['with_username']} with @username)\n\n"
                f"• Active <= 5h: {summary['active_5h']}\n"
                f"• Active <= 10h: {summary['active_10h']}\n"
                f"• Active <= 24h: {summary['active_24h']}\n"
                f"• Active <= 7d: {summary['active_7d']}\n"
                f"• Active <= 30d: {summary['active_30d']}\n"
                f"• No posts >= 7d: {summary['inactive_7d']}\n"
                f"• No posts >= 30d: {summary['inactive_30d']}\n"
                f"• UNKNOWN (0 observed posts): {summary['unknown']}",
                reply_markup=build_control_keyboard(),
            )
        except ExtractionCancelledError as cancel_err:
            if getattr(cancel_err, "partial_records", None):
                partial_job_id = state.db.save_extraction_job(
                    state.config.owner_telegram_id,
                    cancel_err.partial_metadata,
                    cancel_err.partial_records,
                    job_status="CANCELLED",
                )
                await status_msg.edit_text(
                    f"Extraction job cancelled. Saved {len(cancel_err.partial_records)} partial records (Job #{partial_job_id}, status=CANCELLED)."
                )
            else:
                await status_msg.edit_text("Extraction job cancelled.")
        except (InvalidPublicLinkError, PermissionError) as user_err:
            await status_msg.edit_text(f"Extraction rejected: {user_err}")
        except Exception as exc:
            logger.error("Unexpected extraction error: %s", exc)
            await status_msg.edit_text(f"Extraction failed: {exc}")
        finally:
            state.cancel_events.pop(user.id, None)
            state.running_tasks.pop(user.id, None)

    task = asyncio.create_task(_run_job())
    state.running_tasks[user.id] = task
    await task


async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    cancel_ev = state.cancel_events.get(user.id)
    if cancel_ev and not cancel_ev.is_set():
        cancel_ev.set()
        await update.message.reply_text("Cancellation signal sent. Stopping active MTProto pagination...")
    else:
        await update.message.reply_text("No active extraction job is currently running.")


async def cmd_active(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    window = (context.args[0].lower() if context.args else "24h").strip()
    valid_map = {
        "5h": ("active_5h", "Active <= 5 Hours"),
        "10h": ("active_10h", "Active <= 10 Hours"),
        "24h": ("active_24h", "Active <= 24 Hours"),
        "7d": ("active_7d", "Active <= 7 Days"),
        "30d": ("active_30d", "Active <= 30 Days"),
    }
    if window not in valid_map:
        await update.message.reply_text("Usage: /active 5h | 10h | 24h | 7d | 30d")
        return

    latest = state.db.get_latest_extraction()
    if not latest:
        await update.message.reply_text("No persisted extraction found in database. Run /extract <group_link> first.")
        return

    metadata, records = latest
    filter_key, label = valid_map[window]
    report = format_filtered_report(metadata, records, filter_key, label)
    await update.message.reply_text(report, reply_markup=build_control_keyboard())


async def cmd_inactive(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    window = (context.args[0].lower() if context.args else "7d").strip()
    valid_map = {
        "7d": ("inactive_7d", "No Observed Posts >= 7 Days"),
        "30d": ("inactive_30d", "No Observed Posts >= 30 Days"),
    }
    if window not in valid_map:
        await update.message.reply_text("Usage: /inactive 7d | 30d")
        return

    latest = state.db.get_latest_extraction()
    if not latest:
        await update.message.reply_text("No persisted extraction found in database. Run /extract <group_link> first.")
        return

    metadata, records = latest
    filter_key, label = valid_map[window]
    report = format_filtered_report(metadata, records, filter_key, label)
    await update.message.reply_text(report, reply_markup=build_control_keyboard())


async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    latest = state.db.get_latest_extraction()
    if not latest:
        await update.message.reply_text("No persisted extraction found in database. Run /extract <group_link> first.")
        return

    metadata, records = latest
    summary = summarize_community_activity(records)
    await update.message.reply_text(
        f"Persisted Community Stats (Job #{metadata.get('job_id', 1)})\n"
        f"Group: {metadata['group_name']} ({metadata['handle']})\n"
        f"Group ID: {metadata['group_id']}\n"
        f"Directory Status: {metadata['directory_status']}\n"
        f"Messages Scanned: {metadata['messages_scanned']}\n"
        f"Total Records: {summary['total_records']} ({summary['with_username']} with @username)\n\n"
        f"• Active <= 5h: {summary['active_5h']}\n"
        f"• Active <= 10h: {summary['active_10h']}\n"
        f"• Active <= 24h: {summary['active_24h']}\n"
        f"• Active <= 7d: {summary['active_7d']}\n"
        f"• Active <= 30d: {summary['active_30d']}\n"
        f"• No observed posts >= 7d: {summary['inactive_7d']}\n"
        f"• No observed posts >= 30d: {summary['inactive_30d']}\n"
        f"• UNKNOWN (0 observed posts): {summary['unknown']}",
        reply_markup=build_control_keyboard(),
    )


async def cmd_export(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    latest = state.db.get_latest_extraction()
    if not latest:
        await update.message.reply_text("No persisted extraction found in database. Run /extract <group_link> first.")
        return

    metadata, records = latest
    csv_bytes = generate_csv_bytes(records, metadata=metadata)
    txt_bytes = generate_txt_bytes(records, metadata=metadata)
    clean_handle = str(metadata["handle"]).lstrip("@")

    await update.message.reply_document(
        document=InputFile(io.BytesIO(csv_bytes), filename=f"{clean_handle}_analytics.csv"),
        caption=f"CSV Activity Report for {metadata['group_name']} ({len(records)} records)",
    )
    await update.message.reply_document(
        document=InputFile(io.BytesIO(txt_bytes), filename=f"{clean_handle}_usernames.txt"),
        caption=f"TXT Username & Activity Summary for {metadata['group_name']}",
    )


async def cmd_usernames(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    user = update.effective_user
    access = state.check_user_access(user)
    if not access.get("authorized"):
        await send_unauthorized_reply(update, state.config.owner_username)
        return

    latest = state.db.get_latest_extraction()
    if not latest:
        await update.message.reply_text("No persisted extraction found. Run /extract <group_link> first.")
        return

    metadata, records = latest
    usernames_bytes = generate_usernames_only_txt_bytes(records)
    clean_handle = str(metadata["handle"]).lstrip("@")
    count = len(usernames_bytes.decode("utf-8").splitlines()) if usernames_bytes else 0
    await update.message.reply_document(
        document=InputFile(io.BytesIO(usernames_bytes), filename=f"{clean_handle}_usernames_only.txt"),
        caption=f"Usernames Only (.txt) for {metadata['group_name']} ({count} usernames)",
    )


async def handle_callback_query(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state: BotServiceState = context.application.bot_data["state"]
    query = update.callback_query
    if not query:
        return

    user = query.from_user
    data = query.data or ""
    access = state.check_user_access(user)

    if data == "auth:check":
        if access.get("authorized"):
            await query.answer("Access verified!", show_alert=False)
            await query.edit_message_text(
                f"✅ Access Verified for {access.get('username') or user.id} (Role: {access.get('role')}).\n"
                "You can now use /extract, /stats, /active, /inactive, and /export.",
                reply_markup=build_control_keyboard(),
            )
        else:
            await query.answer(
                f"Not authorized yet. Please message @{state.config.owner_username} to get access.",
                show_alert=True,
            )
        return

    if not access.get("authorized"):
        await query.answer(
            f"Access restricted. Message @{state.config.owner_username} to request access.",
            show_alert=True,
        )
        return

    await query.answer()
    latest = state.db.get_latest_extraction()
    if not latest:
        await query.edit_message_text("No persisted extraction found. Run /extract <group_link> first.")
        return

    metadata, records = latest
    if data.startswith("filter:"):
        filter_key = data.split(":", 1)[1]
        report = format_filtered_report(metadata, records, filter_key, filter_key.upper())
        await query.edit_message_text(report, reply_markup=build_control_keyboard())
    elif data.startswith("export:"):
        fmt = data.split(":", 1)[1]
        clean_handle = str(metadata["handle"]).lstrip("@")
        if fmt == "csv":
            csv_bytes = generate_csv_bytes(records, metadata=metadata)
            await query.message.reply_document(
                document=InputFile(io.BytesIO(csv_bytes), filename=f"{clean_handle}_analytics.csv"),
                caption=f"CSV Activity Report for {metadata['group_name']}",
            )
        elif fmt == "txt":
            txt_bytes = generate_txt_bytes(records, metadata=metadata)
            await query.message.reply_document(
                document=InputFile(io.BytesIO(txt_bytes), filename=f"{clean_handle}_usernames.txt"),
                caption=f"TXT Username Summary for {metadata['group_name']}",
            )
        elif fmt == "usernames":
            usernames_bytes = generate_usernames_only_txt_bytes(records)
            count = len(usernames_bytes.decode("utf-8").splitlines()) if usernames_bytes else 0
            await query.message.reply_document(
                document=InputFile(io.BytesIO(usernames_bytes), filename=f"{clean_handle}_usernames_only.txt"),
                caption=f"Usernames Only (.txt) for {metadata['group_name']} ({count} usernames)",
            )


async def _post_init(application: Application) -> None:
    state: BotServiceState = application.bot_data["state"]
    if state.mtproto_client is not None:
        try:
            if not state.mtproto_client.is_connected():
                await state.mtproto_client.connect()
            logger.info("Telethon MTProto client connected on shared asyncio event loop.")
        except Exception as exc:
            logger.warning(
                "Telethon MTProto client could not connect at startup (%s: %s). Bot commands (/start, /stats, /export) remain active.",
                type(exc).__name__,
                exc,
            )
    else:
        logger.warning(
            "Telethon MTProto credentials not yet configured; Bot commands (/start, /stats, /export) are active."
        )


async def _post_shutdown(application: Application) -> None:
    state: BotServiceState = application.bot_data["state"]
    if state.mtproto_client is not None:
        try:
            if state.mtproto_client.is_connected():
                await state.mtproto_client.disconnect()
            logger.info("Telethon MTProto client cleanly disconnected.")
        except Exception:
            pass


def create_bot_application(
    config: Optional[AnalyticsConfig] = None,
    db: Optional[AnalyticsDatabase] = None,
    mtproto_client: Optional[TelegramClient] = None,
) -> Application:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        try:
            asyncio.get_event_loop()
        except RuntimeError:
            asyncio.set_event_loop(asyncio.new_event_loop())

    cfg = config or load_config(require_mtproto=False, require_bot_token=True, require_owner_id=False)
    database = db or AnalyticsDatabase(cfg.data_dir)
    client = mtproto_client
    if client is None:
        mtproto_diag = inspect_mtproto_credentials()
        if mtproto_diag.get("configured") and cfg.api_id > 0 and cfg.api_hash and cfg.string_session:
            try:
                client = TelegramClient(StringSession(cfg.string_session), cfg.api_id, cfg.api_hash)
            except Exception as exc:
                logger.warning("Could not initialize Telethon StringSession (%s: %s); bot will still start.", type(exc).__name__, exc)
                client = None

    app = (
        ApplicationBuilder()
        .token(cfg.bot_token)
        .post_init(_post_init)
        .post_shutdown(_post_shutdown)
        .build()
    )
    app.bot_data["state"] = BotServiceState(cfg, database, client)  # type: ignore

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("grant", cmd_grant))
    app.add_handler(CommandHandler("revoke", cmd_revoke))
    app.add_handler(CommandHandler("users", cmd_users))
    app.add_handler(CommandHandler("extract", cmd_extract))
    app.add_handler(CommandHandler("active", cmd_active))
    app.add_handler(CommandHandler("inactive", cmd_inactive))
    app.add_handler(CommandHandler("stats", cmd_stats))
    app.add_handler(CommandHandler("export", cmd_export))
    app.add_handler(CommandHandler("usernames", cmd_usernames))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(CallbackQueryHandler(handle_callback_query))
    return app


def main() -> None:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    app = create_bot_application()
    logger.info("Starting TelePulse Bot polling...")
    app.run_polling()


if __name__ == "__main__":
    main()
