# TelePulse Community Analytics — Pterodactyl-Ready & Database-Free Edition

TelePulse Community Analytics is a database-free Telegram community analytics platform that extracts publicly accessible participant directories and message-author activity from public Telegram groups **without joining the target group**, protected by a hardcoded backend extraction password (`server.ts`, line 17) and backed by atomic local JSON storage (`data/extractions.json` and `data/settings.json`).

---

## 1. Pterodactyl Hosting Quick-Start Guide (`Moonlight` Server)

This project is pre-configured to run out-of-the-box on your **Pterodactyl** server:

| Setting | Value |
| :--- | :--- |
| **Server Name** | `Moonlight` |
| **Docker Image** | `ghcr.io/parkervcp/yolks:nodejs_24` (Node.js 24) |
| **Application Directory** | `/home/container/` |
| **Startup Command** | `npm start` (automatically executes `bash ./start.sh`) |
| **Listening Address** | `0.0.0.0` |
| **Server Port Allocation** | `2040` (reads `process.env.PORT` or `process.env.SERVER_PORT`, fallback `2040`) |
| **Persistent Local Storage** | `/home/container/data/extractions.json` & `/home/container/data/settings.json` |
| **Database Required** | **NONE** (Zero PostgreSQL, Supabase, Firebase, MongoDB, or SQLite) |

### How Node.js 24 + Python 3.11+ Work Together on `yolks:nodejs_24`
Pterodactyl's `ghcr.io/parkervcp/yolks:nodejs_24` container provides Node.js 24 in an unprivileged user environment (`container` user, no `root` or `apt`). When `npm start` runs `start.sh`:
1. `start.sh` checks for an existing Python 3.11+ interpreter (`PYTHON_EXECUTABLE`, `PYTHON_BIN`, `/home/container/.python/bin/python3`, or system `python3`).
2. If Python 3 is not installed in the container image, `start.sh` **automatically downloads and extracts a portable, rootless Python 3.12 runtime** (`python-build-standalone`) into `/home/container/.python/` and exports `PYTHON_EXECUTABLE=/home/container/.python/bin/python3`.
3. Pure-Python Telethon dependencies (`telethon`, `python-dotenv`, `pyaes`, `rsa`) are pre-bundled in `/home/container/.pydeps/` and verified before the Express server starts.

---

## 2. Step-by-Step Pterodactyl Deployment Instructions

### Step 1: Upload and Unarchive `telepulse_pterodactyl_fixed.zip`
1. Open your **Pterodactyl Panel** and select your server (**Moonlight**).
2. Click the **Files** tab (`https://panel.Register-hosting.com/server/<id>/files`).
3. Delete any old/broken files (including any old `package-lock.json` or `node_modules`) if needed, then upload **`telepulse_pterodactyl_fixed.zip`** directly into `/home/container/`.
4. Click the `...` menu next to `telepulse_pterodactyl_fixed.zip` and click **Unarchive**.
5. Verify that `package.json`, `package-lock.json`, `server.ts`, `start.sh`, `dist/`, `data/`, `.pydeps/`, and `telegram_analytics_bot/` sit directly inside `/home/container/` (not nested inside a subfolder).
   - `package.json` and `package-lock.json` are aligned with `vite@^8.3.0` (`8.3.5`) and `esbuild@^0.28.0` (`0.28.2`), resolving the `ERESOLVE` peer dependency conflict without `--force` or `--legacy-peer-deps`.
   - Because Pterodactyl runs `npm install` automatically before executing `npm start`, `start.sh` detects that `node_modules` is already populated and skips running a duplicate `npm install`.

### Step 2: Set Your Hardcoded Extraction Password
1. In the Pterodactyl **Files** tab, click on **`server.ts`**.
2. Locate **Line 17**:
   ```ts
   const EXTRACTION_PASSWORD = "CHANGE_THIS_PASSWORD";
   ```
3. Replace `CHANGE_THIS_PASSWORD` inside the double quotes with your secret extraction password, then click **Save Content**.
   - Every `POST /api/extract` request is verified on the backend using constant-time SHA-256 comparison (`crypto.timingSafeEqual`).
   - Repeated failed guesses are rate-limited (`HTTP 429` lockout for 5 minutes after 5 failed attempts).
   - The password is never exposed in frontend code, `.env`, API responses, or logs.

### Step 3: Configure `.env` in `/home/container/`
1. In the Pterodactyl **Files** tab, copy or rename **`.env.example`** to **`.env`** (or create `/home/container/.env`).
2. Fill in your Telegram credentials (note that `PYTHON_EXECUTABLE`, `ENABLE_TELEGRAM_BOT`, and `EXTRACTION_SUBPROCESS_TIMEOUT_MS` are **optional** and fall back to safe defaults automatically):
   ```env
   PORT="2040"
   NODE_ENV="production"

   # Optional — Default: Auto-detect (do not hardcode a Python path)
   PYTHON_EXECUTABLE=""

   TELEGRAM_API_ID="12345678"
   TELEGRAM_API_HASH="your_telegram_api_hash"
   TELEGRAM_STRING_SESSION="your_telethon_string_session"
   TELEGRAM_BOT_TOKEN=""

   # Optional — Default: false (web dashboard & Express extractor work with bot disabled)
   ENABLE_TELEGRAM_BOT="false"
   OWNER_TELEGRAM_ID="6604732125"
   OWNER_TELEGRAM_USERNAME="Bman_Dev"
   MAX_MESSAGE_SCAN_LIMIT="3000"
   # Optional — Default: 300000 (5 minutes)
   EXTRACTION_SUBPROCESS_TIMEOUT_MS="300000"
   ```

### Step 4: How to Generate `TELEGRAM_STRING_SESSION`
To extract full non-member participant directories and scan supergroup message history via Telethon MTProto without joining groups, generate a `TELEGRAM_STRING_SESSION` once on your local machine or via the Pterodactyl console:
```bash
python3 telegram_analytics_bot/session_helper.py
```
Enter your `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, phone number, and login code when prompted. Copy the resulting session string into `TELEGRAM_STRING_SESSION` inside `/home/container/.env`.

### Step 5: Verify Pterodactyl Network Allocation (`2040`) & Startup Command
1. Open the **Network** tab in Pterodactyl and confirm that port **`2040`** is assigned as your Primary Allocation.
2. Open the **Startup** tab in Pterodactyl and verify:
   - **Docker Image**: `ghcr.io/parkervcp/yolks:nodejs_24`
   - **Startup Command**: `npm start` (or `bash ./start.sh`)
3. Open the **Console** tab and click **Start** (or **Restart**).
4. Once you see:
   ```text
   TelePulse Community Analytics (Pterodactyl Ready · Database-Free) listening on http://0.0.0.0:2040
   ```
   open `http://<your-server-ip>:2040` in your browser to access the dashboard.

---

## 3. Database-Free Local JSON Storage (`/home/container/data/`)

All persistent records are stored on the Pterodactyl container filesystem inside `/home/container/data/`:
- `data/extractions.json` — Extraction job history (`metadata` and deduplicated 64-bit `records`).
- `data/settings.json` — Authorized application settings (`owner_username`, `max_message_scan_limit`, and delegated bot usernames).

### Safety Guarantees
- **Persistent on Pterodactyl**: Unlike ephemeral cloud sandboxes, `/home/container/data/` resides on your Pterodactyl server volume and persists across restarts.
- **Exclusive Locking & Atomic Writes**: Concurrent requests are serialized by an in-process mutex in `server.ts` and an OS-level file lock (`data/.storage.lock`) in `telegram_analytics_bot/database.py`, writing to a temporary file and atomically renaming into place.
- **Automatic Corruption Recovery**: If `data/extractions.json` or `data/settings.json` is ever corrupted or truncated, TelePulse automatically backs up the damaged file (`*.corrupt.<timestamp>.bak`) and reinitializes a clean JSON file without crashing.
- **Zero Credential Leakage**: Telegram API hashes, bot tokens, StringSessions, and the extraction password are never written to `data/extractions.json` or `data/settings.json`.

---

## 4. Troubleshooting Common Pterodactyl Issues

- **`ENOENT: package.json not found` on Startup**:
  Ensure `telepulse_pterodactyl_fixed.zip` was unarchived directly into `/home/container/` so `/home/container/package.json` exists at the root level.
- **Dashboard Not Reachable on Port `2040`**:
  Check the Pterodactyl **Network** tab to confirm port `2040` is the primary allocation, and check that `PORT="2040"` in `/home/container/.env` matches the allocated port.
- **Python / Telethon Subprocess Warning**:
  If `PYTHON_EXECUTABLE` is set to a custom path in `.env`, clear it (`PYTHON_EXECUTABLE=""`) so `start.sh` and `server.ts` automatically use system `python3` or `/home/container/.python/bin/python3` with `.pydeps`.
- **`Incorrect extraction password. Extraction denied.` (`HTTP 401`)**:
  Verify that the password typed into the dashboard matches `const EXTRACTION_PASSWORD = "...";` on **line 17 of `server.ts`**, and restart the server after editing `server.ts`.
