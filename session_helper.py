"""
One-Time Interactive StringSession Generator (User MTProto Session)
Run locally once to generate your encrypted TELEGRAM_STRING_SESSION for .env or Render secret storage.
IMPORTANT: Enter your Telegram account PHONE NUMBER (e.g. +1234567890), NOT a Bot Token.
Telegram restricts Bot MTProto sessions from calling GetHistoryRequest (message history)
and ChannelParticipantsRecent (non-admin member pagination).
Never commit the generated string to version control.
"""

import os
import sys

_PYDEPS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".pydeps"))
if os.path.isdir(_PYDEPS_DIR) and _PYDEPS_DIR not in sys.path:
    sys.path.insert(0, _PYDEPS_DIR)

from telethon.sync import TelegramClient
from telethon.sessions import StringSession

if __name__ == "__main__":
    print("=== TelePulse User MTProto StringSession Generator ===")
    print("IMPORTANT: Sign in with your Telegram USER phone number (in international format, e.g. +234... or +1...).")
    print("Do NOT enter a Bot Token (868...:AAF...), because Telegram blocks bots from reading message history (GetHistoryRequest).\n")

    api_id = int(input("Enter TELEGRAM_API_ID from my.telegram.org: ").strip())
    api_hash = input("Enter TELEGRAM_API_HASH from my.telegram.org: ").strip()
    phone = input("Enter your Telegram phone number (e.g. +1234567890): ").strip()

    if ":" in phone:
        print("\n[WARNING] That looks like a Bot Token! Telegram blocks Bot sessions from calling GetHistoryRequest.")
        print("Please re-run and enter your personal/authorized Telegram phone number (+countrycode...) instead.\n")

    client = TelegramClient(StringSession(), api_id, api_hash)
    client.start(phone=lambda: phone)
    me = client.get_me()
    session_str = client.session.save()
    print(f"\nAuthenticated as: {getattr(me, 'first_name', '')} (id={getattr(me, 'id', '')}, bot={getattr(me, 'bot', False)})")
    print("\nCopy the string below into your TELEGRAM_STRING_SESSION environment variable:\n")
    print(session_str)
    client.disconnect()
