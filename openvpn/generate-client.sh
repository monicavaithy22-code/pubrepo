#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: ./openvpn/generate-client.sh <client-name>"
  exit 1
fi

CLIENT_NAME="$1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)"
CONF_DIR="$ROOT_DIR/openvpn-data/conf"
OUTPUT_DIR="$SCRIPT_DIR/clients"
mkdir -p "$OUTPUT_DIR"

if [ -f "$CONF_DIR/pki/issued/${CLIENT_NAME}.crt" ]; then
  if [ -f "$OUTPUT_DIR/${CLIENT_NAME}.ovpn" ]; then
    echo "Client profile already exists: $OUTPUT_DIR/${CLIENT_NAME}.ovpn"
    exit 0
  fi
fi

docker run --rm -it -v "$CONF_DIR:/etc/openvpn" -e CLIENT_NAME="$CLIENT_NAME" kylemanna/openvpn bash -lc '
if [ -f "/etc/openvpn/pki/reqs/$CLIENT_NAME.req" ] && [ ! -f "/etc/openvpn/pki/issued/$CLIENT_NAME.crt" ]; then
  echo "Found stale OpenVPN request for $CLIENT_NAME; removing stale request and key."
  rm -f "/etc/openvpn/pki/reqs/$CLIENT_NAME.req" "/etc/openvpn/pki/private/$CLIENT_NAME.key"
fi

easyrsa build-client-full "$CLIENT_NAME" nopass
'
docker run --rm -v "$CONF_DIR:/etc/openvpn" kylemanna/openvpn ovpn_getclient "$CLIENT_NAME" > "$OUTPUT_DIR/${CLIENT_NAME}.ovpn"

# SecOps only needs client-to-server/private-network reachability for agent
# deployment. Avoid turning imported clients into full-tunnel VPN clients,
# which can break routing when testing from the OpenVPN host itself.
sed -i '/^redirect-gateway def1$/d' "$OUTPUT_DIR/${CLIENT_NAME}.ovpn"

echo "Client profile generated: $OUTPUT_DIR/${CLIENT_NAME}.ovpn"
