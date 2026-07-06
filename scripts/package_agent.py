#!/usr/bin/env python3
"""Build cross-platform agent deployment packages.

This script prepares installer bundles for Linux/macOS, Windows, and VPN client
profiles for iOS connectivity.
"""

import argparse
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
PACKAGE_FILES_COMMON = ["agent.py", "requirements.txt", "config.example.json"]
PACKAGE_FILES_UNIX = PACKAGE_FILES_COMMON + ["install.py"]
PACKAGE_FILES_WIN = PACKAGE_FILES_COMMON + ["install_windows.py", "service_wrapper.py"]

README_TEXT = """SecOps Agent Deployment Package

This archive contains the SecOps agent files and the installer script for the target platform.

Install steps:
  1. Extract the archive.
  2. Edit config.example.json or copy a generated config.json into the agent directory.
  3. Run the platform installer.

Linux/macOS:
  sudo python3 install.py --server http://YOUR_SERVER:8000 --token YOUR_TOKEN

Windows:
  python install_windows.py --server http://YOUR_SERVER:8000 --token YOUR_TOKEN

NOTE: iOS devices cannot host the SecOps agent. iOS support is limited to OpenVPN connectivity
via the OpenVPN Connect app.
"""

CLIENT_README_TEXT = """OpenVPN Client Profile Package

This package contains a .ovpn profile that can be imported into OpenVPN Connect on:
  - Windows
  - macOS
  - iOS

Import the profile into the OpenVPN client and connect to the SecOps VPN server. Once
connected, your remote client systems can be reached from the server-side network.
"""


def build_package(name, files, archive_format):
    package_dir = DIST / name
    if package_dir.exists():
        shutil.rmtree(package_dir)
    package_dir.mkdir(parents=True, exist_ok=True)

    for filename in files:
        src = ROOT / filename
        if not src.exists():
            raise FileNotFoundError(f"Missing required package file: {src}")
        shutil.copy(src, package_dir / src.name)

    (package_dir / "README.txt").write_text(README_TEXT)

    archive_path = DIST / f"{name}.{archive_format}"
    shutil.make_archive(str(archive_path.with_suffix("")), archive_format, root_dir=package_dir)
    print(f"Created package: {archive_path}")


def build_vpn_package():
    package_dir = DIST / "openvpn-ios-client"
    if package_dir.exists():
        shutil.rmtree(package_dir)
    package_dir.mkdir(parents=True, exist_ok=True)

    (package_dir / "README.txt").write_text(CLIENT_README_TEXT)
    archive_path = DIST / "openvpn-ios-client.zip"
    shutil.make_archive(str(archive_path.with_suffix("")), "zip", root_dir=package_dir)
    print(f"Created iOS VPN profile package: {archive_path}")


def main():
    parser = argparse.ArgumentParser(description="Build SecOps agent deployment packages")
    parser.add_argument("--server", default="http://YOUR_SERVER:8000", help="Default server URL for README hints")
    parser.add_argument("--token", default="YOUR_TOKEN", help="Default agent token for README hints")
    args = parser.parse_args()

    DIST.mkdir(parents=True, exist_ok=True)

    build_package("secops-agent-linux", PACKAGE_FILES_UNIX, "gztar")
    build_package("secops-agent-macos", PACKAGE_FILES_UNIX, "gztar")
    build_package("secops-agent-windows", PACKAGE_FILES_WIN, "zip")
    build_vpn_package()

    print("\nPackages built in ./dist")


if __name__ == "__main__":
    main()
