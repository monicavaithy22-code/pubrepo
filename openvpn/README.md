# OpenVPN Setup for SecOps

This repository now includes optional OpenVPN support for remote client connectivity.
Use OpenVPN to connect remote client systems to your SecOps server network, then deploy
agent packages over the VPN.

## Docker Compose Service
The OpenVPN service is defined in `docker-compose.yml` as `openvpn`.

## Initialize OpenVPN
Run the initialization script from the repo root:

```bash
OVPN_HOST=your.server.fqdn ./openvpn/init-openvpn.sh
```

This creates the server config in `openvpn-data/conf`.

## Start the VPN
```bash
docker-compose up -d openvpn
```

## Create a client profile
```bash
./openvpn/generate-client.sh client1
```

The generated `.ovpn` file will be stored in `openvpn/clients/client1.ovpn`.
Profiles are generated for split-tunnel deployment access, so they do not
redirect all client traffic through the VPN.

## Client Platforms
- Windows / macOS: use the OpenVPN Connect client or any compatible OpenVPN client.
- iOS: use OpenVPN Connect and import the `.ovpn` profile.

## Usage
1. Connect the remote client system to the VPN.
2. Use SSH / WinRM / Ansible over the VPN to install the agent package on remote hosts.
3. Linux and macOS hosts can run `install.py`.
4. Windows hosts can run `install_windows.py`.

## Important
- iOS devices can connect to the VPN but cannot host the SecOps agent.
- The OpenVPN setup in this repo is intended for remote network access and agent deployment,
  not as a mobile agent host.
- Import generated client profiles on remote client systems, not on the OpenVPN
  server itself. Connecting from the server back to itself can produce misleading
  route gateway warnings.
