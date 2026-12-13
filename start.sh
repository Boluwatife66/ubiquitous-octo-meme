#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo "  TelePulse Community Analytics — Pterodactyl Startup"
echo "============================================================"

# 1. Resolve application directory (/home/container on Pterodactyl, else script dir)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -d "/home/container" ] && [ -f "/home/container/package.json" ]; then
  APP_DIR="/home/container"
else
  APP_DIR="$SCRIPT_DIR"
fi
cd "$APP_DIR"
echo "[Startup] Working directory: $APP_DIR"

# 2. Load environment variables from .env if present (without overriding panel env vars)
if [ -f "$APP_DIR/.env" ]; then
  echo "[Startup] Loading environment variables from .env (preserving panel overrides)..."
  while IFS= read -r line || [ -n "$line" ]; do
    trimmed="$(echo "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [[ -z "$trimmed" || "$trimmed" == \#* ]]; then
      continue
    fi
    if [[ "$trimmed" == *=* ]]; then
      key="${trimmed%%=*}"
      val="${trimmed#*=}"
      key="$(echo "$key" | tr -d '[:space:]')"
      # Strip optional surrounding quotes
      val="${val%\"}"
      val="${val#\"}"
      val="${val%\'}"
      val="${val#\'}"
      current_val="${!key:-}"
      if [ -z "$current_val" ] || [ "$current_val" = "false" ] || [ "$current_val" = "12345678" ] || [ "$current_val" = "your_telegram_api_hash" ] || [ "$current_val" = "your_telethon_string_session" ] || [ "$current_val" = "your_botfather_token" ]; then
        if [ -n "$val" ]; then
          export "$key=$val"
        fi
      fi
    fi
  done < "$APP_DIR/.env"
fi

# 3. Verify Node.js runtime
if ! command -v node >/dev/null 2>&1; then
  echo "[Fatal] Node.js is not installed or not in PATH."
  exit 1
fi
echo "[Startup] Node.js version: $(node -v)"

# 4. Resolve or bootstrap Python 3.11+ runtime (auto-detected without hardcoded container paths)
resolve_python() {
  local candidates=()
  if [ -n "${PYTHON_EXECUTABLE:-}" ] && [ "${PYTHON_EXECUTABLE}" != "auto" ] && [ "${PYTHON_EXECUTABLE}" != "auto-detect" ]; then
    candidates+=("$PYTHON_EXECUTABLE")
  fi
  if [ -n "${PYTHON_BIN:-}" ] && [ "${PYTHON_BIN}" != "auto" ] && [ "${PYTHON_BIN}" != "auto-detect" ]; then
    candidates+=("$PYTHON_BIN")
  fi
  candidates+=(
    "$APP_DIR/.python/bin/python3"
    "$APP_DIR/venv/bin/python3"
    "$APP_DIR/venv/bin/python"
    "$APP_DIR/.venv/bin/python3"
    "$APP_DIR/.venv/bin/python"
    "python3"
    "python"
  )
  for cmd in "${candidates[@]}"; do
    if command -v "$cmd" >/dev/null 2>&1; then
      if "$cmd" -c "import sys; assert sys.version_info >= (3, 9)" >/dev/null 2>&1; then
        command -v "$cmd"
        return 0
      fi
    elif [ -x "$cmd" ]; then
      if "$cmd" -c "import sys; assert sys.version_info >= (3, 9)" >/dev/null 2>&1; then
        echo "$cmd"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON_CMD=""
if PYTHON_CMD="$(resolve_python)"; then
  echo "[Startup] Auto-detected Python runtime: $PYTHON_CMD ($("$PYTHON_CMD" --version 2>&1))"
else
  echo "[Startup] Python 3 not found in system PATH. Bootstrapping standalone user-space Python 3.12 into $APP_DIR/.python..."
  ARCH="$(uname -m)"
  if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    PY_ARCH="aarch64-unknown-linux-gnu"
  else
    PY_ARCH="x86_64-unknown-linux-gnu"
  fi
  PY_URL="https://github.com/indygreg/python-build-standalone/releases/download/20241016/cpython-3.12.7+20241016-${PY_ARCH}-install_only_stripped.tar.gz"
  mkdir -p "$APP_DIR/.python_tmp"
  ARCHIVE_PATH="$APP_DIR/.python_tmp/python.tar.gz"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$PY_URL" -o "$ARCHIVE_PATH"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$PY_URL" -O "$ARCHIVE_PATH"
  else
    node -e '
      const https = require("https");
      const fs = require("fs");
      const url = process.argv[1];
      const dest = process.argv[2];
      function get(u) {
        https.get(u, (res) => {
          if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
            return get(res.headers.location);
          }
          if (res.statusCode !== 200) {
            console.error("Download failed with status " + res.statusCode);
            process.exit(1);
          }
          const file = fs.createWriteStream(dest);
          res.pipe(file);
          file.on("finish", () => file.close(() => process.exit(0)));
        }).on("error", (err) => { console.error(err); process.exit(1); });
      }
      get(url);
    ' "$PY_URL" "$ARCHIVE_PATH"
  fi
  rm -rf "$APP_DIR/.python"
  mkdir -p "$APP_DIR/.python"
  tar -xzf "$ARCHIVE_PATH" -C "$APP_DIR/.python" --strip-components=1
  rm -rf "$APP_DIR/.python_tmp"
  if [ -x "$APP_DIR/.python/bin/python3" ]; then
    PYTHON_CMD="$APP_DIR/.python/bin/python3"
    echo "[Startup] Standalone Python installed: $($PYTHON_CMD --version 2>&1)"
  else
    echo "[Fatal] Failed to bootstrap standalone Python runtime."
    exit 1
  fi
fi

export PYTHON_EXECUTABLE="$PYTHON_CMD"
export PYTHON_BIN="$PYTHON_CMD"
export PYTHONPATH="$APP_DIR/.pydeps:$APP_DIR:$APP_DIR/telegram_analytics_bot:${PYTHONPATH:-}"
export ENABLE_TELEGRAM_BOT="${ENABLE_TELEGRAM_BOT:-false}"
export EXTRACTION_SUBPROCESS_TIMEOUT_MS="${EXTRACTION_SUBPROCESS_TIMEOUT_MS:-300000}"

# 5. Verify/install Python dependencies in .pydeps (skip reinstall when already present)
if [ -f "$APP_DIR/requirements.txt" ]; then
  REQ_FILE="$APP_DIR/requirements.txt"
else
  REQ_FILE="$APP_DIR/telegram_analytics_bot/requirements.txt"
fi
REQ_HASH_FILE="$APP_DIR/.pydeps/.requirements.sha256"
CURRENT_REQ_HASH=""
if [ -f "$REQ_FILE" ] && command -v sha256sum >/dev/null 2>&1; then
  CURRENT_REQ_HASH="$(sha256sum "$REQ_FILE" | awk '{print $1}')"
fi

NEED_PY_DEPS=0
if ! "$PYTHON_CMD" -c "import telethon, telegram" >/dev/null 2>&1; then
  NEED_PY_DEPS=1
elif [ -n "$CURRENT_REQ_HASH" ] && [ -f "$REQ_HASH_FILE" ]; then
  SAVED_REQ_HASH="$(cat "$REQ_HASH_FILE" 2>/dev/null || true)"
  if [ "$CURRENT_REQ_HASH" != "$SAVED_REQ_HASH" ]; then
    if "$PYTHON_CMD" -m pip --version >/dev/null 2>&1; then
      NEED_PY_DEPS=1
    fi
  fi
fi

if [ "$NEED_PY_DEPS" -eq 1 ]; then
  echo "[Startup] Installing Python dependencies into $APP_DIR/.pydeps from $REQ_FILE..."
  mkdir -p "$APP_DIR/.pydeps"
  if ! "$PYTHON_CMD" -m pip --version >/dev/null 2>&1; then
    "$PYTHON_CMD" -m ensurepip --upgrade >/dev/null 2>&1 || true
  fi
  if ! "$PYTHON_CMD" -m pip --version >/dev/null 2>&1; then
    echo "[Startup] System Python lacks pip; bootstrapping standalone pip into $APP_DIR/.pydeps..."
    GET_PIP_PATH="$APP_DIR/.pydeps/get-pip.py"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "https://bootstrap.pypa.io/get-pip.py" -o "$GET_PIP_PATH"
    elif command -v wget >/dev/null 2>&1; then
      wget -q "https://bootstrap.pypa.io/get-pip.py" -O "$GET_PIP_PATH"
    fi
    if [ -f "$GET_PIP_PATH" ]; then
      "$PYTHON_CMD" "$GET_PIP_PATH" --no-cache-dir --target "$APP_DIR/.pydeps" >/dev/null 2>&1 || true
      rm -f "$GET_PIP_PATH"
    fi
  fi
  "$PYTHON_CMD" -m pip install --no-cache-dir --upgrade --target "$APP_DIR/.pydeps" -r "$REQ_FILE"
  if [ -n "$CURRENT_REQ_HASH" ]; then
    echo "$CURRENT_REQ_HASH" > "$REQ_HASH_FILE"
  fi
else
  if [ -n "$CURRENT_REQ_HASH" ] && [ ! -f "$REQ_HASH_FILE" ]; then
    mkdir -p "$APP_DIR/.pydeps"
    echo "$CURRENT_REQ_HASH" > "$REQ_HASH_FILE"
  fi
  echo "[Startup] Python dependencies (Telethon $( "$PYTHON_CMD" -c 'import telethon; print(telethon.__version__)' 2>/dev/null || echo 'verified' )) verified in .pydeps."
fi

# 6. Verify Node.js dependencies (Pterodactyl runs npm install before startup; skip duplicate npm install when node_modules is present)
if [ -d "$APP_DIR/node_modules" ] && [ -d "$APP_DIR/node_modules/express" ] && [ -x "$APP_DIR/node_modules/.bin/tsx" ]; then
  echo "[Startup] Node.js dependencies already installed in node_modules (skipping duplicate npm install)."
else
  echo "[Startup] Installing Node.js dependencies..."
  npm install --no-audit --no-fund
fi

# 7. Ensure local JSON storage directory and files exist
mkdir -p "$APP_DIR/data"
if [ ! -f "$APP_DIR/data/extractions.json" ]; then
  echo '{"schema_version":1,"storage_engine":"LOCAL_JSON_NO_DATABASE","updated_at":"1970-01-01T00:00:00Z","next_job_id":1,"jobs":[]}' > "$APP_DIR/data/extractions.json"
fi
if [ ! -f "$APP_DIR/data/settings.json" ]; then
  echo '{"schema_version":1,"storage_engine":"LOCAL_JSON_NO_DATABASE","updated_at":"1970-01-01T00:00:00Z","owner_username":"@Bman_Dev","max_message_scan_limit":3000,"authorized_users":[]}' > "$APP_DIR/data/settings.json"
fi
echo "[Startup] Local JSON storage verified at $APP_DIR/data/"

# 8. Build React production frontend if dist/index.html is missing
if [ ! -f "$APP_DIR/dist/index.html" ]; then
  echo "[Startup] Building React production dashboard (dist/)..."
  npm run build
else
  echo "[Startup] Production frontend build (dist/index.html) verified."
fi

# 9. Optional background Telegram Bot (starts if ENABLE_TELEGRAM_BOT=true OR if a real TELEGRAM_BOT_TOKEN is configured)
if [ "${ENABLE_TELEGRAM_BOT}" = "true" ] || [ "${ENABLE_TELEGRAM_BOT}" = "1" ] || [[ "${TELEGRAM_BOT_TOKEN:-}" == *:* && "${TELEGRAM_BOT_TOKEN:-}" != "your_botfather_token" ]]; then
  if [ -n "${TELEGRAM_BOT_TOKEN:-}" ] && [ "${TELEGRAM_BOT_TOKEN}" != "your_botfather_token" ]; then
    export ENABLE_TELEGRAM_BOT="true"
    echo "[Startup] Launching Telegram Bot ($APP_DIR/telegram_analytics_bot/bot.py) in background..."
    "$PYTHON_CMD" "$APP_DIR/telegram_analytics_bot/bot.py" &
  else
    echo "[Startup] ENABLE_TELEGRAM_BOT=true, but TELEGRAM_BOT_TOKEN is not set; skipping background bot. Web dashboard & Express extractor remain active."
  fi
else
  echo "[Startup] Optional Telegram Bot disabled (ENABLE_TELEGRAM_BOT=${ENABLE_TELEGRAM_BOT}). Web dashboard & Express extractor active."
fi

# 10. Start Express server in foreground on 0.0.0.0:${PORT:-${SERVER_PORT:-2040}}
export PORT="${PORT:-${SERVER_PORT:-2040}}"
export NODE_ENV="production"
export SERVE_STATIC_DIST="true"
echo "[Startup] Starting TelePulse Server in foreground on 0.0.0.0:${PORT} (Subprocess Timeout: ${EXTRACTION_SUBPROCESS_TIMEOUT_MS}ms)..."
exec ./node_modules/.bin/tsx "$APP_DIR/server.ts"
