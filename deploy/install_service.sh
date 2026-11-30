#!/usr/bin/env bash
# Story 9: run the monitor and the detector as background services (systemd).
# They start at boot and restart if they crash.
#
#   bash deploy/install_service.sh             install + start both services
#   bash deploy/install_service.sh --remove    stop + remove them
#
# Logs:    journalctl -u canary-detector -f
# Status:  systemctl status canary-monitor canary-detector
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="${SUDO_USER:-$USER}"
PY="$REPO/data/.venv/bin/python"
UNITS=/etc/systemd/system

if [[ "${1:-}" == "--remove" ]]; then
    sudo systemctl disable --now canary-detector canary-monitor 2>/dev/null || true
    sudo rm -f "$UNITS/canary-detector.service" "$UNITS/canary-monitor.service"
    sudo systemctl daemon-reload
    echo "Removed."
    exit 0
fi

[[ -x "$PY" ]] || { echo "No virtualenv at $PY - create data/.venv first."; exit 1; }
[[ -f "$REPO/model/output/model.joblib" ]] || { echo "No model at model/output/model.joblib."; exit 1; }
"$PY" -m pip install -q -r "$REPO/contracts/requirements.txt"

# The monitor runs as root (auditd process lookup). SUDO_UID/GID make it hand its
# log files back to the normal user, exactly as when it is started with sudo.
sudo tee "$UNITS/canary-monitor.service" >/dev/null <<EOF
[Unit]
Description=Lord of the Pings - canary file-activity monitor (Story 3)
After=auditd.service

[Service]
WorkingDirectory=$REPO/data
Environment=PYTHONUNBUFFERED=1 SUDO_UID=$(id -u "$RUN_USER") SUDO_GID=$(id -g "$RUN_USER")
ExecStart=$PY $REPO/data/monitor.py --quiet
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

sudo tee "$UNITS/canary-detector.service" >/dev/null <<EOF
[Unit]
Description=Lord of the Pings - live ransomware detector (Story 9)
After=canary-monitor.service
Wants=canary-monitor.service

[Service]
User=$RUN_USER
WorkingDirectory=$REPO
Environment=PYTHONUNBUFFERED=1
ExecStart=$PY $REPO/deploy/detector_service.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now canary-monitor canary-detector
sleep 2
systemctl --no-pager --lines=0 status canary-monitor canary-detector || true
echo
echo "Running. Alerts: journalctl -u canary-detector -f"
