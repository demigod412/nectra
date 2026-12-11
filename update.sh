#!/usr/bin/env bash
# ==============================================================================
# NECTRA Platform — One-Command Production Updater (Python Backend)
# Run on your server to pull the latest updates from GitHub and restart services:
#   cd /var/www/nectra-platform && sudo bash update.sh
# ==============================================================================

set -euo pipefail

# ANSI Colors
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "\n${CYAN}================================================================${NC}"
echo -e "${CYAN}             Updating Platform to Latest Version                ${NC}"
echo -e "${CYAN}================================================================${NC}\n"

# 1. Determine working directory
INSTALL_DIR="/var/www/nectra-platform"
if [ ! -d "$INSTALL_DIR" ]; then
  INSTALL_DIR="$(pwd)"
fi

cd "$INSTALL_DIR"
echo -e "${BOLD}[1/5] Operating in: ${INSTALL_DIR}${NC}"

# Auto-repair git configuration if .git directory was omitted
if [ ! -d "$INSTALL_DIR/.git" ]; then
  echo -e "${YELLOW}[!] Git metadata missing. Initializing git link to GitHub repository...${NC}"
  git init
  git remote add origin https://github.com/demigod412/nectra.git 2>/dev/null || git remote set-url origin https://github.com/demigod412/nectra.git
  git branch -M main || true
fi

# 2. Pull latest code from GitHub main branch
echo -e "\n${BOLD}[2/5] Fetching latest commits from GitHub...${NC}"
git fetch origin main
git reset --hard origin/main
git branch --set-upstream-to=origin/main main || true
echo -e "${GREEN}[✓] Successfully updated to latest commit $(git rev-parse --short HEAD).${NC}"

# 3. Back up the database before the new code can migrate it
echo -e "\n${BOLD}[3/5] Backing up data...${NC}"
DB=""
grep -q '^DB_PATH=' .env 2>/dev/null && DB=$(grep '^DB_PATH=' .env | cut -d= -f2-)
DB="${DB:-$INSTALL_DIR/data/nectra.db}"
if [ -f "$DB" ]; then
  mkdir -p "$INSTALL_DIR/data/backups"
  STAMP=$(date +%Y%m%dT%H%M%S)
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DB" ".backup '$INSTALL_DIR/data/backups/pre-update-$STAMP.db'"
  else
    cp "$DB" "$INSTALL_DIR/data/backups/pre-update-$STAMP.db"
  fi
  echo -e "${GREEN}[✓] Backed up to data/backups/pre-update-$STAMP.db${NC}"
else
  echo -e "${YELLOW}[!] No database yet — skipping backup.${NC}"
fi

# 4. Update Python dependencies inside the venv
echo -e "\n${BOLD}[4/5] Updating Python dependencies...${NC}"
if [ -x "$INSTALL_DIR/.venv/bin/pip" ]; then
  "$INSTALL_DIR/.venv/bin/pip" install -r py_server/requirements.txt
else
  echo -e "${RED}[!] .venv is missing — run install.sh once, or: python3 -m venv .venv && .venv/bin/pip install -r py_server/requirements.txt${NC}"
  exit 1
fi

# 5. Restart the service (unit already uses the venv)
echo -e "\n${BOLD}[5/5] Restarting platform service...${NC}"
RESTARTED=0
if systemctl list-unit-files 2>/dev/null | grep -q "nectra.service"; then
  UNIT=/etc/systemd/system/nectra.service
  # Older updates rewrote the unit to the system interpreter; repair to the venv.
  if ! grep -q ".venv/bin/python" "$UNIT"; then
    CURRENT_USER=$(grep "^User=" "$UNIT" | cut -d= -f2 || echo "root")
    cat > "$UNIT" << EOF
[Unit]
Description=NECTRA Platform (FastAPI)
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=${CURRENT_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${INSTALL_DIR}/.venv/bin/python -m uvicorn app:app --app-dir py_server --host 127.0.0.1 --port 3000
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=20
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=${INSTALL_DIR}/data

[Install]
WantedBy=multi-user.target
EOF
    echo -e "${GREEN}[✓] Repaired systemd unit to use the venv${NC}"
  fi
  systemctl daemon-reload
  systemctl restart nectra.service
  sleep 3
  BOUND_PORT=$(grep -oE '\-\-port [0-9]+' "$UNIT" | awk '{print $2}' || true)
  BOUND_PORT="${BOUND_PORT:-3000}"
  if systemctl is-active --quiet nectra.service && \
     curl -fsS "http://127.0.0.1:${BOUND_PORT}/api/health" >/dev/null 2>&1; then
    echo -e "${GREEN}[✓] Systemd service nectra.service is ACTIVE and healthy!${NC}"
    RESTARTED=1
  else
    echo -e "${RED}[!] Systemd service failed to start. Checking journal logs:${NC}"
    journalctl -u nectra.service -n 20 --no-pager
    exit 1
  fi
fi

if [ "$RESTARTED" -eq 0 ]; then
  echo -e "${YELLOW}[!] nectra.service not active. You can run manually via:${NC}"
  echo -e "    python3 -m uvicorn app:app --app-dir py_server --host 0.0.0.0 --port 3000"
fi

echo -e "\n${GREEN}================================================================${NC}"
echo -e "${GREEN}       ✓ Platform update completed successfully!                ${NC}"
echo -e "${GREEN}================================================================${NC}\n"
