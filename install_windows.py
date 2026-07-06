"""
SecOps Agent Windows Installer
Run as Administrator: python install_windows.py --server http://... --token ...
Registers the agent as a Windows Service that starts on boot.
"""

import os
import sys
import json
import shutil
import argparse
import subprocess
import socket
import uuid
from pathlib import Path

AGENT_DIR  = Path(r"C:\secops-agent")
CONFIG_DIR = Path(r"C:\secops-agent")


def run(cmd, check=True):
    print(f"  > {' '.join(str(c) for c in cmd)}")
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def install(server_url, pushgateway_url, token, interval):
    print("\n[1/5] Creating agent directory...")
    AGENT_DIR.mkdir(parents=True, exist_ok=True)

    print("[2/5] Copying agent files...")
    shutil.copy("agent.py", AGENT_DIR / "agent.py")
    shutil.copy("service_wrapper.py", AGENT_DIR / "service_wrapper.py")

    print("[3/5] Installing dependencies...")
    run([sys.executable, "-m", "pip", "install", "--quiet",
         "psutil", "requests", "prometheus-client", "pywin32"])

    # Run pywin32 post-install
    try:
        scripts = Path(sys.prefix) / "Scripts" / "pywin32_postinstall.py"
        if scripts.exists():
            run([sys.executable, str(scripts), "-install"])
    except Exception:
        pass

    print("[4/5] Writing config...")
    config = {
        "server_url":      server_url,
        "pushgateway_url": pushgateway_url,
        "agent_token":     token,
        "agent_id":        f"{socket.gethostname()}-{uuid.uuid4().hex[:12]}",
        "scan_interval":   interval,
        "log_level":       "INFO",
    }
    config_path = CONFIG_DIR / "config.json"
    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)

    print("[5/5] Registering Windows Service...")
    svc_script = str(AGENT_DIR / "service_wrapper.py")
    run([sys.executable, svc_script, "--startup", "auto", "install"])
    run([sys.executable, svc_script, "start"])

    print(f"\n✓ Agent installed as Windows Service!")
    print(f"  Check status: sc query SecOpsAgent")
    print(f"  View logs:    {AGENT_DIR}\\secops-agent.log")
    print(f"  Stop:         sc stop SecOpsAgent")


def main():
    if not is_admin():
        print("Error: must run as Administrator")
        print("Right-click cmd.exe → Run as administrator")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="SecOps Agent Windows Installer")
    parser.add_argument("--server",      required=True)
    parser.add_argument("--pushgateway", default=None)
    parser.add_argument("--token",       required=True)
    parser.add_argument("--interval",    type=int, default=300)
    args = parser.parse_args()

    pushgateway = args.pushgateway or args.server.rsplit(":", 1)[0] + ":9091"

    print("SecOps Agent Installer — Windows")
    print(f"Server:      {args.server}")
    print(f"Pushgateway: {pushgateway}")

    install(args.server, pushgateway, args.token, args.interval)


if __name__ == "__main__":
    main()
