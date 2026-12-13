# TelePulse Community Analytics Bot (`telegram_analytics_bot`) — Database-Free MVP

This directory contains the Python MTProto non-member extractor, local JSON storage engine (`data/extractions.json` & `data/settings.json`), and Telegram Bot service.

## Key Modules

- `database.py`: Database-free `LocalJsonStorage` engine (`AnalyticsDatabase` alias) that stores extraction history in `data/extractions.json` and authorized settings in `data/settings.json` using cross-platform exclusive file locking (`data/.storage.lock`) and atomic `.tmp` + `os.fsync` + `os.replace` writes. Zero SQL, SQLite, PostgreSQL, or Supabase dependencies.
- `config.py`: Fail-closed `OWNER_TELEGRAM_ID` and Telegram MTProto credential validator (`TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_STRING_SESSION`, `TELEGRAM_BOT_TOKEN`).
- `extractor.py`: Strict non-member MTProto extractor with `NonJoiningClientWrapper` and `assert_non_joining_request()`.
- `feasibility_test.py`: Live and simulated non-member feasibility verifier (Tests A–E) serializing verified records.
- `activity_tracker.py`: Sliding-window message activity classifier (`5h`, `10h`, `24h`, `7d`, `30d`, `UNKNOWN`) and 64-bit string ID serializer.
- `exporter.py`: UTF-8 CSV and formatted TXT username / `id:<user_id>` exporter.
- `bot.py`: Telegram Bot service (`/start`, `/help`, `/grant`, `/revoke`, `/users`, `/extract`, `/active`, `/inactive`, `/stats`, `/export`, `/cancel`) sharing `data/extractions.json` and `data/settings.json`.
- `render.yaml`: Database-free Render deployment blueprint (note: Render Free uses temporary local storage across restarts/redeploys).
- `tests/test_all.py`: 35-test automated verification suite.
