# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Common Development Commands

- **Create a virtual environment**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```
- **Install dependencies**
  ```bash
  pip install -r requirements.txt
  ```
- **Run the agent manually (for testing)**
  ```bash
  python agent.py
  ```
- **Install the agent as a service** (Linux/macOS)
  ```bash
  sudo python3 install.py --server http://YOUR_SERVER:8000 --token YOUR_TOKEN
  ```
- **Start the full monitoring stack** (requires Docker)
  ```bash
  docker-compose up -d
  ```
- **Stop the stack**
  ```bash
  docker-compose down
  ```
- **View stack logs**
  ```bash
  docker-compose logs -f
  ```
- **Run a single test** (if a test suite is added later, use pytest):
  ```bash
  pytest path/to/test_file.py::test_name
  ```

## High‑Level Architecture

- **`agent.py`** – Core daemon that periodically collects:
  - System information (hostname, IP, OS, uptime)
  - Resource usage (CPU, RAM, Disk)
  - SBOM (installed packages via dpkg, rpm, brew, winget, choco, pip)
  - Open network ports with risk classification
  It then pushes these metrics to two back‑ends:
  - **Prometheus Pushgateway** (via `push_prometheus`) → Prometheus → Grafana dashboards.
  - **FastAPI backend** (via `push_api`) → PostgreSQL → React UI.

- **Installation scripts** (`install.py`, `install_windows.py`)
  - Deploy the agent under `/opt/secops-agent` (Linux/macOS) or `C:\secops-agent` (Windows).
  - Set up a systemd service (`secops-agent.service`) on Linux or a launchd plist on macOS, and a Windows service wrapper.
  - Generate a configuration file (`config.json`) from supplied arguments.

- **Docker Compose stack** (`docker-compose.yml`)
  - **Prometheus** – scrapes metrics from the Pushgateway.
  - **Pushgateway** – receives metric pushes from the agent.
  - **Grafana** – visualises Prometheus data; pre‑provisioned datasource.
  - **PostgreSQL** – stores reports received by the optional FastAPI service.
  - **FastAPI service** (commented out) – can be enabled for Phase 3 to receive JSON reports.

- **Configuration** (`config.example.json`)
  - `server_url`, `pushgateway_url`, `agent_token`, `scan_interval`, `log_level`.
  - Copy to `/etc/secops-agent/config.json` (or the local `config.json` for dev) and edit.

- **Service management**
  - Linux: `systemctl {status,stop,start} secops-agent`
  - macOS: `launchctl {list,stop,start}` for `io.secops.agent`
  - Windows: `sc {query,stop,start} SecOpsAgent`

## Useful References

- **README.md** – provides quick‑install snippets and data‑flow diagram.
- **`secops_Agent/README.md`** – placeholder for agent‑specific notes.
- **`docker-compose.yml`** – defines the monitoring stack.
- **`install.py` / `install_windows.py`** – detailed service installation steps.

---

Future Claude Code instances should consult this file for the standard commands, the overall data‑flow, and where to find the main entry point (`agent.py`).