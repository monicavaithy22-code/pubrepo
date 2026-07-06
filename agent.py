"""
SecOps Monitoring Agent
Cross-platform: Linux / Windows / macOS
Collects: OS info, IP, CPU/RAM/Disk, SBOM, Open Ports
Pushes to: Prometheus Pushgateway + FastAPI backend
"""

import os
import sys
import time
import json
import socket
import platform
import logging
import subprocess
import uuid
from datetime import datetime
from pathlib import Path

import psutil
import requests
from prometheus_client import CollectorRegistry, Gauge, push_to_gateway

# ── Config ─────────────────────────────────────────────────────────────────────

CONFIG_PATHS = {
    "linux":   "/etc/secops-agent/config.json",
    "darwin":  "/etc/secops-agent/config.json",
    "windows": r"C:\secops-agent\config.json",
}

DEFAULT_CONFIG = {
    "server_url":      "http://your-server:8000",
    "pushgateway_url": "http://your-server:9091",
    "agent_token":     "REPLACE_WITH_TOKEN",
    "agent_id":        None,
    "scan_interval":   60,
    "log_level":       "INFO",
}

# ── Logging ────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
log = logging.getLogger("secops-agent")

# ── Config Loader ──────────────────────────────────────────────────────────────

def load_config() -> dict:
    system = platform.system().lower()
    config_path = CONFIG_PATHS.get(system, CONFIG_PATHS["linux"])
    path = Path(config_path)
    
    # First, check for config.json in current directory
    local_config = Path("config.json")
    if local_config.exists():
        with open(local_config) as f:
            cfg = json.load(f)
        cfg = ensure_agent_id(cfg, local_config)
        log.info(f"Config loaded from {local_config}")
        return cfg
    
    # Then check system path
    if path.exists():
        with open(path) as f:
            cfg = json.load(f)
        cfg = ensure_agent_id(cfg, path)
        log.info(f"Config loaded from {config_path}")
        return cfg
    
    log.warning(f"No config at {local_config} or {config_path} — using defaults")
    cfg = DEFAULT_CONFIG.copy()
    cfg["agent_id"] = make_agent_id()
    return cfg


def make_agent_id() -> str:
    return f"{socket.gethostname()}-{uuid.uuid4().hex[:12]}"


def ensure_agent_id(config: dict, config_path: Path) -> dict:
    if config.get("agent_id"):
        return config

    config["agent_id"] = make_agent_id()
    try:
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)
    except Exception as exc:
        log.warning(f"Could not persist generated agent_id: {exc}")
    return config

# ── Collector: System Info ─────────────────────────────────────────────────────

def collect_system_info(config=None) -> dict:
    hostname = socket.gethostname()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        ip = socket.gethostbyname(hostname)

    system  = platform.system()
    release = platform.release()
    arch    = platform.machine()
    uptime  = int(time.time() - psutil.boot_time())

    if system == "Linux":
        try:
            import distro
            os_name = f"{distro.name()} {distro.version()}"
        except ImportError:
            os_name = f"Linux {release}"
    elif system == "Darwin":
        os_name = f"macOS {platform.mac_ver()[0]}"
    else:
        os_name = f"Windows {release}"

    return {
        "agent_id":   (config or {}).get("agent_id") or make_agent_id(),
        "hostname":  hostname,
        "ip":        ip,
        "os":        os_name,
        "kernel":    release,
        "arch":      arch,
        "platform":  system,
        "uptime_s":  uptime,
        "timestamp": datetime.utcnow().isoformat(),
    }

# ── Collector: Resources ───────────────────────────────────────────────────────

def collect_resources() -> dict:
    cpu  = psutil.cpu_percent(interval=None)
    ram  = psutil.virtual_memory()
    disk = psutil.disk_usage("/")

    return {
        "cpu_percent":   cpu,
        "cpu_cores":     psutil.cpu_count(logical=True),
        "ram_percent":   ram.percent,
        "ram_used_gb":   round(ram.used  / 1024**3, 2),
        "ram_total_gb":  round(ram.total / 1024**3, 2),
        "disk_percent":  disk.percent,
        "disk_used_gb":  round(disk.used  / 1024**3, 2),
        "disk_total_gb": round(disk.total / 1024**3, 2),
    }

# ── Collector: SBOM ───────────────────────────────────────────────────────────

def collect_sbom() -> list:
    system = platform.system()
    packages = []
    if system == "Linux":
        packages += _sbom_dpkg()
        packages += _sbom_rpm()
        packages += _sbom_pip()
    elif system == "Darwin":
        packages += _sbom_brew()
        packages += _sbom_pip()
    elif system == "Windows":
        packages += _sbom_winget()
        packages += _sbom_choco()
        packages += _sbom_pip()
    return packages


def _sbom_dpkg() -> list:
    pkgs = []
    try:
        out = subprocess.check_output(
            ["dpkg-query", "-W", "-f=${Package}|${Version}|${Status}\n"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for line in out.strip().splitlines():
            p = line.split("|")
            if len(p) >= 3 and "installed" in p[2]:
                pkgs.append({"name": p[0], "version": p[1], "manager": "dpkg"})
    except Exception:
        pass
    return pkgs


def _sbom_rpm() -> list:
    pkgs = []
    try:
        out = subprocess.check_output(
            ["rpm", "-qa", "--queryformat", "%{NAME}|%{VERSION}-%{RELEASE}\n"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for line in out.strip().splitlines():
            p = line.split("|")
            if len(p) == 2:
                pkgs.append({"name": p[0], "version": p[1], "manager": "rpm"})
    except Exception:
        pass
    return pkgs


def _sbom_brew() -> list:
    pkgs = []
    try:
        out = subprocess.check_output(
            ["brew", "list", "--versions"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for line in out.strip().splitlines():
            p = line.split()
            if len(p) >= 2:
                pkgs.append({"name": p[0], "version": p[-1], "manager": "brew"})
    except Exception:
        pass
    return pkgs


def _sbom_winget() -> list:
    pkgs = []
    try:
        out = subprocess.check_output(
            ["winget", "list", "--accept-source-agreements"],
            stderr=subprocess.DEVNULL, text=True,
            encoding="utf-8", errors="ignore",
        )
        for line in out.strip().splitlines()[3:]:
            p = line.split()
            if len(p) >= 2:
                pkgs.append({"name": p[0], "version": p[1], "manager": "winget"})
    except Exception:
        pass
    return pkgs


def _sbom_choco() -> list:
    pkgs = []
    try:
        out = subprocess.check_output(
            ["choco", "list", "--local-only", "--limit-output"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for line in out.strip().splitlines():
            p = line.split("|")
            if len(p) == 2:
                pkgs.append({"name": p[0], "version": p[1], "manager": "choco"})
    except Exception:
        pass
    return pkgs


def _sbom_pip() -> list:
    pkgs = []
    outdated = {}
    try:
        out = subprocess.check_output(
            [sys.executable, "-m", "pip", "list", "--outdated", "--format=json"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for pkg in json.loads(out):
            outdated[pkg["name"]] = pkg["latest_version"]
    except Exception:
        pass

    try:
        out = subprocess.check_output(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            stderr=subprocess.DEVNULL, text=True,
        )
        for pkg in json.loads(out):
            pkg_info = {"name": pkg["name"], "version": pkg["version"], "manager": "pip"}
            if pkg["name"] in outdated:
                pkg_info["outdated"] = True
                pkg_info["latest_version"] = outdated[pkg["name"]]
            else:
                pkg_info["outdated"] = False
            pkgs.append(pkg_info)
    except Exception:
        pass
    return pkgs

# ── Collector: Open Ports ─────────────────────────────────────────────────────

RISKY_PORTS = {
    21: "critical", 22: "high",     23: "critical", 25: "high",
    80: "medium",   111: "high",    135: "high",    139: "high",
    443: "low",     445: "critical",1433: "critical",3306: "critical",
    3389: "critical",5432: "high",  5900: "critical",6379: "critical",
    8080: "medium", 8443: "medium", 9200: "critical",27017: "critical",
}

def collect_open_ports() -> list:
    ports = []
    seen  = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != "LISTEN":
                continue
            port  = conn.laddr.port
            proto = "TCP"
            if (port, proto) in seen:
                continue
            seen.add((port, proto))

            proc = "unknown"
            try:
                if conn.pid:
                    proc = psutil.Process(conn.pid).name()
            except Exception:
                pass

            ports.append({
                "port":    port,
                "proto":   proto,
                "process": proc,
                "pid":     conn.pid,
                "risk":    RISKY_PORTS.get(port, "low"),
            })
    except Exception as e:
        log.warning(f"Port scan error: {e}")
    return sorted(ports, key=lambda x: x["port"])

# ── Prometheus Push ───────────────────────────────────────────────────────────

def push_prometheus(config: dict, sys_info: dict, resources: dict,
                    sbom: list, ports: list):
    reg     = CollectorRegistry()
    agent_id = sys_info["agent_id"]
    host    = sys_info["hostname"]
    ip      = sys_info["ip"]
    lbl     = ["agent_id", "host", "ip"]
    gauges  = {}

    def g(name, desc, extra_labels=None):
        label_names = tuple(lbl + (extra_labels or []))
        key = (name, label_names)
        if key not in gauges:
            gauges[key] = Gauge(name, desc, label_names, registry=reg)
        return gauges[key]

    # Resources
    base_labels = {"agent_id": agent_id, "host": host, "ip": ip}
    g("secops_cpu_percent",   "CPU usage %").labels(**base_labels).set(resources["cpu_percent"])
    g("secops_ram_percent",   "RAM usage %").labels(**base_labels).set(resources["ram_percent"])
    g("secops_disk_percent",  "Disk usage %").labels(**base_labels).set(resources["disk_percent"])
    g("secops_uptime_seconds","Uptime seconds").labels(**base_labels).set(sys_info["uptime_s"])

    # System info
    g("secops_system_info", "System info", extra_labels=["os", "kernel", "arch", "platform"]).labels(
        agent_id=agent_id,
        host=host,
        ip=ip,
        os=sys_info["os"],
        kernel=sys_info["kernel"],
        arch=sys_info["arch"],
        platform=sys_info["platform"],
    ).set(1)

    # SBOM
    manager_counts = {}
    for pkg in sbom:
        manager_counts[pkg["manager"]] = manager_counts.get(pkg["manager"], 0) + 1
        outdated = str(pkg.get("outdated", False)).lower()
        g("secops_package_info", "Package info", extra_labels=["manager", "package", "version", "outdated"]).labels(
            agent_id=agent_id,
            host=host,
            ip=ip,
            manager=pkg["manager"],
            package=pkg["name"],
            version=pkg["version"],
            outdated=outdated,
        ).set(1)
        if pkg.get("outdated"):
            g("secops_outdated_package_info", "Outdated package info", extra_labels=["manager", "package", "current_version", "latest_version"]).labels(
                agent_id=agent_id,
                host=host,
                ip=ip,
                manager=pkg["manager"],
                package=pkg["name"],
                current_version=pkg["version"],
                latest_version=pkg["latest_version"],
            ).set(1)
    for manager, count in manager_counts.items():
        g("secops_packages_by_manager", "Package count by manager", extra_labels=["manager"]).labels(
            agent_id=agent_id, host=host, ip=ip, manager=manager
        ).set(count)
    g("secops_packages_total", "Total packages").labels(**base_labels).set(len(sbom))

    # Ports
    risky = sum(1 for p in ports if p["risk"] in ("critical", "high"))
    port_counts = {}
    for p in ports:
        port_str = str(p["port"])
        g("secops_port_info", "Port info", extra_labels=["port", "process", "risk"]).labels(
            agent_id=agent_id,
            host=host,
            ip=ip,
            port=port_str,
            process=p["process"],
            risk=p["risk"],
        ).set(1)
        port_counts[p["risk"]] = port_counts.get(p["risk"], 0) + 1
        if p["risk"] in ("critical", "high"):
            g("secops_risky_port_info", "Risky port info", extra_labels=["port", "process", "risk"]).labels(
                agent_id=agent_id,
                host=host,
                ip=ip,
                port=port_str,
                process=p["process"],
                risk=p["risk"],
            ).set(1)
    for risk, count in port_counts.items():
        g("secops_port_count_by_risk", "Port count by risk", extra_labels=["risk"]).labels(
            agent_id=agent_id, host=host, ip=ip, risk=risk
        ).set(count)
    g("secops_open_ports_total", "Open ports").labels(**base_labels).set(len(ports))
    g("secops_risky_ports",      "Risky ports").labels(**base_labels).set(risky)

    try:
        push_to_gateway(
            config["pushgateway_url"],
            job="secops_agent",
            registry=reg,
            grouping_key={"agent_id": agent_id},
        )
        log.info(f"  Prometheus push OK → {config['pushgateway_url']}")
    except Exception as e:
        log.error(f"  Prometheus push FAILED: {e}")

# ── FastAPI Push ──────────────────────────────────────────────────────────────

def push_api(config: dict, sys_info: dict, resources: dict,
             sbom: list, ports: list):
    url     = config["server_url"].rstrip("/") + "/api/agent/report"
    headers = {
        "Authorization": f"Bearer {config['agent_token']}",
        "Content-Type":  "application/json",
    }
    payload = {
        "system":      sys_info,
        "resources":   resources,
        "sbom":        sbom,
        "ports":       ports,
        "reported_at": datetime.utcnow().isoformat(),
    }
    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=15)
        if resp.status_code == 200:
            log.info(f"  API push OK → {url}")
        else:
            log.warning(f"  API push {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        log.error(f"  API push FAILED: {e}")

# ── Scan Loop ─────────────────────────────────────────────────────────────────

def run_scan(config: dict):
    log.info("━━ Scan starting ━━━━━━━━━━━━━━━━━━━━━━━━━━")

    log.info("[1/4] Collecting system info...")
    sys_info = collect_system_info(config)
    log.info(f"      {sys_info['hostname']} | {sys_info['ip']} | {sys_info['os']}")

    log.info("[2/4] Collecting resources...")
    resources = collect_resources()
    log.info(f"      CPU {resources['cpu_percent']}% | RAM {resources['ram_percent']}% | Disk {resources['disk_percent']}%")

    log.info("[3/4] Collecting SBOM...")
    sbom = collect_sbom()
    log.info(f"      {len(sbom)} packages found")

    log.info("[4/4] Scanning open ports...")
    ports = collect_open_ports()
    risky = sum(1 for p in ports if p["risk"] in ("critical", "high"))
    log.info(f"      {len(ports)} open ports | {risky} risky")

    log.info("Pushing metrics to Prometheus...")
    push_prometheus(config, sys_info, resources, sbom, ports)

    log.info("Pushing records to FastAPI...")
    push_api(config, sys_info, resources, sbom, ports)

    log.info("━━ Scan complete ━━━━━━━━━━━━━━━━━━━━━━━━━━\n")


def main():
    log.info("SecOps Agent v1.0 starting")
    config = load_config()
    log.info(f"Server:      {config['server_url']}")
    log.info(f"Pushgateway: {config['pushgateway_url']}")
    log.info(f"Interval:    {config['scan_interval']}s\n")

    while True:
        scan_started_at = time.time()
        try:
            run_scan(config)
        except Exception as e:
            log.error(f"Scan failed: {e}")
        elapsed = max(0.0, time.time() - scan_started_at)
        sleep_for = max(0.0, float(config["scan_interval"]) - elapsed)
        log.info(f"Sleeping {sleep_for:.2f}s until next scan...")
        time.sleep(sleep_for)


if __name__ == "__main__":
    main()
