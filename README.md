# SecOps Agent

## About
Cross‑platform monitoring agent for the SECOPS Vulnerability Monitor stack. It collects system information, resource usage, software bill‑of‑materials (SBOM), and open network ports, then pushes the data to a Prometheus Pushgateway and optionally to a FastAPI backend for storage and UI.

## Requirements
- **Python 3.8+** with packages from `requirements.txt`
- **Docker** (for the full monitoring stack)
- System service manager:
  - `systemd` on Linux
  - `launchd` on macOS
  - Windows Service (via `pywin32`)
- Network ports: 9090 (Prometheus), 9091 (Pushgateway), 3000 (Grafana UI), 8000 (FastAPI), 5432 (PostgreSQL)

## Structure & Modules
| Path | Purpose |
|------|---------|
| `agent.py` | Core daemon – collects data and pushes to back‑ends |
| `install.py` | Installer for Linux/macOS (systemd or launchd) |
| `install_windows.py` | Installer for Windows (service wrapper) |
| `service_wrapper.py` | Windows service entry point |
| `requirements.txt` | Python dependencies |
| `config.example.json` | Example configuration file |
| `docker-compose.yml` | Docker services: Prometheus, Pushgateway, Grafana, PostgreSQL, optional FastAPI |
| `README.md` | This documentation |

## Architecture
- **Agent (`agent.py`)** runs on each host, periodically collecting:
  - System info (hostname, IP, OS, kernel, uptime)
  - Resource usage (CPU, RAM, Disk)
  - SBOM (installed packages via dpkg, rpm, brew, winget, choco, pip)
  - Open ports with risk classification
- **Pushgateway** receives metric pushes from the agent and exposes them to **Prometheus**.
- **Prometheus** scrapes the Pushgateway and provides metrics to **Grafana** for visualization.
- **FastAPI Backend** (optional, Phase 3) receives JSON reports and stores them in **PostgreSQL**, which powers a React UI.

## Data Flow
```
agent.py
  ├─ push_prometheus() → Pushgateway:9091 → Prometheus:9090 → Grafana:3000
  └─ push_api()        → FastAPI:8000/api/agent/report → PostgreSQL:5432 → React UI:5174
```

## Installation
### Quick Install (service)
#### Linux (Ubuntu/Debian/CentOS)
```bash
sudo python3 install.py \
  --server http://YOUR_SERVER:8000 \
  --token YOUR_TOKEN_HERE \
  --interval 300
```
#### macOS
```bash
sudo python3 install.py \
  --server http://YOUR_SERVER:8000 \
  --token YOUR_TOKEN_HERE
```
#### Windows (run as Administrator)
```cmd
python install_windows.py ^
  --server http://YOUR_SERVER:8000 ^
  --token YOUR_TOKEN_HERE
```

### Manual Run (for testing)
```bash
# Install Python dependencies
pip install -r requirements.txt

# Copy example config and edit values
cp config.example.json /etc/secops-agent/config.json
# edit /etc/secops-agent/config.json → set server_url, pushgateway_url, agent_token, etc.

# Run the agent directly
python agent.py
```

## Docker Stack (full monitoring stack)
```bash
# Start all services
docker-compose up -d

# Stop the stack
docker-compose down

# View live logs
docker-compose logs -f
```

## OpenVPN Remote Deployment
The repository can now host an OpenVPN server alongside the monitoring stack. This allows remote client systems to connect securely to the server network so you can deploy the agent packages over VPN.

### Start OpenVPN
```bash
OVPN_HOST=your.server.fqdn ./openvpn/init-openvpn.sh
docker-compose up -d openvpn
```

### Create a VPN client profile
```bash
./openvpn/generate-client.sh client1
```

The generated `.ovpn` file will be available under `openvpn/clients/client1.ovpn`.
Profiles are split-tunnel by default for agent deployment access; they do not
redirect all client traffic through the VPN.

### Supported clients
- Windows / macOS: OpenVPN Connect or compatible OpenVPN client
- iOS: OpenVPN Connect (import the `.ovpn` profile)

### Notes
- iOS devices can connect to the VPN, but they cannot run the SecOps Python agent.
- Use SSH/Ansible/WinRM over the VPN to install the agent on remote Linux and Windows clients.
- Import generated profiles on remote client systems. Importing a client profile
  on the OpenVPN server itself can produce misleading route gateway warnings.

## Packaging Agent Installers
Build deployable agent packages for Linux/macOS and Windows:

```bash
python3 scripts/package_agent.py
```

This creates:
- `dist/secops-agent-linux.tar.gz`
- `dist/secops-agent-macos.tar.gz`
- `dist/secops-agent-windows.zip`
- `dist/openvpn-ios-client.zip`

## Service Management
### Linux (systemd)
```bash
systemctl status secops-agent   # check status
systemctl stop   secops-agent   # stop
systemctl start  secops-agent   # start
journalctl -u secops-agent -f   # live logs
```
### macOS (launchd)
```bash
launchctl list | grep secops           # check running
launchctl stop  io.secops.agent        # stop
launchctl start io.secops.agent        # start
tail -f /var/log/secops-agent.log      # logs
```
### Windows (service)
```cmd
sc query SecOpsAgent          # check status
sc stop  SecOpsAgent          # stop
sc start SecOpsAgent          # start
type C:\secops-agent\secops-agent.log  # view logs
```

## Configuration Reference
| Key | Description | Default |
|-----|-------------|---------|
| `server_url` | FastAPI backend base URL | — |
| `pushgateway_url` | Prometheus Pushgateway URL | — |
| `agent_token` | Bearer token for API authentication | — |
| `scan_interval` | Seconds between scans | 300 |
| `log_level` | INFO or DEBUG | INFO |

---

Future contributors should consult this file for installation, service management, and the overall data flow of the SecOps monitoring stack.
