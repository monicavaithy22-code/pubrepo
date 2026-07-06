#!/usr/bin/env python3
"""
SecOps Agent Installer
Supports: Linux (systemd) | macOS (launchd)
Run as root: sudo python3 install.py --server http://your-server:8000 --token YOUR_TOKEN
"""

import os
import sys
import json
import shutil
import argparse
import platform
import subprocess
import socket
import uuid
from pathlib import Path

AGENT_DIR    = Path("/opt/secops-agent")
CONFIG_DIR   = Path("/etc/secops-agent")
SERVICE_NAME = "secops-agent"

SYSTEMD_SERVICE = """[Unit]
Description=SecOps Monitoring Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/secops-agent/venv/bin/python /opt/secops-agent/agent.py
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

LAUNCHD_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.secops.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/opt/secops-agent/venv/bin/python</string>
        <string>/opt/secops-agent/agent.py</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/secops-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/secops-agent-error.log</string>
</dict>
</plist>
"""


def run(cmd, check=True):
    print(f"  $ {' '.join(cmd)}")
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def install_linux(server_url, pushgateway_url, token, interval):
    print("\n[1/5] Creating directories...")
    AGENT_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    print("[2/5] Copying agent files...")
    shutil.copy("agent.py", AGENT_DIR / "agent.py")

    print("[3/5] Creating Python venv + installing dependencies...")
    run([sys.executable, "-m", "venv", str(AGENT_DIR / "venv")])
    pip = str(AGENT_DIR / "venv/bin/pip")
    run([pip, "install", "--quiet",
         "psutil", "requests", "prometheus-client", "distro"])

    print("[4/5] Writing config...")
    config = {
        "server_url":      server_url,
        "pushgateway_url": pushgateway_url,
        "agent_token":     token,
        "agent_id":        f"{socket.gethostname()}-{uuid.uuid4().hex[:12]}",
        "scan_interval":   interval,
        "log_level":       "INFO",
    }
    with open(CONFIG_DIR / "config.json", "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(CONFIG_DIR / "config.json", 0o600)

    print("[5/5] Installing systemd service...")
    svc_path = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
    svc_path.write_text(SYSTEMD_SERVICE)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", SERVICE_NAME])
    run(["systemctl", "start",  SERVICE_NAME])

    print(f"\n✓ Agent installed and running!")
    print(f"  Check status: systemctl status {SERVICE_NAME}")
    print(f"  View logs:    journalctl -u {SERVICE_NAME} -f")


def install_macos(server_url, pushgateway_url, token, interval):
    print("\n[1/5] Creating directories...")
    AGENT_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    print("[2/5] Copying agent files...")
    shutil.copy("agent.py", AGENT_DIR / "agent.py")

    print("[3/5] Creating Python venv + installing dependencies...")
    run([sys.executable, "-m", "venv", str(AGENT_DIR / "venv")])
    pip = str(AGENT_DIR / "venv/bin/pip")
    run([pip, "install", "--quiet",
         "psutil", "requests", "prometheus-client"])

    print("[4/5] Writing config...")
    config = {
        "server_url":      server_url,
        "pushgateway_url": pushgateway_url,
        "agent_token":     token,
        "agent_id":        f"{socket.gethostname()}-{uuid.uuid4().hex[:12]}",
        "scan_interval":   interval,
        "log_level":       "INFO",
    }
    with open(CONFIG_DIR / "config.json", "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(CONFIG_DIR / "config.json", 0o600)

    print("[5/5] Installing launchd service...")
    plist_path = Path("/Library/LaunchDaemons/io.secops.agent.plist")
    plist_path.write_text(LAUNCHD_PLIST)
    run(["launchctl", "load", "-w", str(plist_path)])

    print(f"\n✓ Agent installed and running!")
    print(f"  Check status: launchctl list | grep secops")
    print(f"  View logs:    tail -f /var/log/secops-agent.log")


def main():
    parser = argparse.ArgumentParser(description="SecOps Agent Installer")
    parser.add_argument("--server",      required=True,
                        help="FastAPI server URL e.g. http://10.0.0.100:8000")
    parser.add_argument("--pushgateway", default=None,
                        help="Pushgateway URL (defaults to server:9091)")
    parser.add_argument("--token",       required=True,
                        help="Agent auth token from your dashboard")
    parser.add_argument("--interval",    type=int, default=300,
                        help="Scan interval in seconds (default: 300)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Error: installer must be run as root (sudo python3 install.py ...)")
        sys.exit(1)

    pushgateway = args.pushgateway or args.server.rsplit(":", 1)[0] + ":9091"

    system = platform.system()
    print(f"SecOps Agent Installer — {system}")
    print(f"Server:      {args.server}")
    print(f"Pushgateway: {pushgateway}")

    if system == "Linux":
        install_linux(args.server, pushgateway, args.token, args.interval)
    elif system == "Darwin":
        install_macos(args.server, pushgateway, args.token, args.interval)
    else:
        print(f"Use install_windows.py for Windows")
        sys.exit(1)


if __name__ == "__main__":
    main()
