#!/usr/bin/env bash
set -euo pipefail

if [ -z "${OVPN_HOST:-}" ]; then
  echo "Usage: OVPN_HOST=your.server.fqdn ./openvpn/init-openvpn.sh"
  echo "Set OVPN_HOST to the public host name or IP address for VPN clients."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)"
CONF_DIR="$ROOT_DIR/openvpn-data/conf"
mkdir -p "$CONF_DIR"

docker run --rm -v "$CONF_DIR:/etc/openvpn" kylemanna/openvpn ovpn_genconfig -u udp://${OVPN_HOST}
docker run --rm -it -v "$CONF_DIR:/etc/openvpn" kylemanna/openvpn ovpn_initpki

echo "OpenVPN server configuration initialized in openvpn-data/conf"
echo "Create client profiles with ./openvpn/generate-client.sh <client-name>"
