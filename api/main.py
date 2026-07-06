"""
FastAPI Backend for SecOps Agent
Provides REST API for agent data and serves React frontend
"""
import os
import json
import base64
import hashlib
import hmac
import secrets
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from ai_service import generate_security_recommendation
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime, timezone

# Database configuration
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://secops:secops123@postgres:5434/secops")

app = FastAPI(title="SecOps Agent API", version="1.0.0")

class AIRecommendationRequest(BaseModel):
    hostname: str | None = None
    issue_type: str
    severity: str | None = None
    description: str | None = None
    port: str | None = None
    service: str | None = None
    software: str | None = None
    version: str | None = None

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database engine
engine = create_engine(DATABASE_URL)
LEGACY_ADMIN_HASH = "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4oA3BHdmmy"


def _ensure_runtime_schema():
    """Keep optional package metadata columns available for newer agent payloads."""
    statements = [
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS outdated BOOLEAN DEFAULT FALSE",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS latest_version VARCHAR(255)",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS lts_version VARCHAR(255)",
        "ALTER TABLE agent_reports ADD COLUMN IF NOT EXISTS agent_id VARCHAR(255)",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS name VARCHAR(255)",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(20) DEFAULT 'user'",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255)",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT NOW()",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMP",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS assigned_systems JSONB DEFAULT '[]'::jsonb",
    ]
    try:
        with engine.begin() as conn:
            for statement in statements:
                conn.execute(text(statement))
    except Exception:
        # The base schema may not exist yet during very early startup; requests can retry later.
        pass


_ensure_runtime_schema()


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 120000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def _verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash:
        return False

    if stored_hash.startswith("pbkdf2_sha256$"):
        try:
            _, iterations, salt_b64, digest_b64 = stored_hash.split("$", 3)
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected = base64.b64decode(digest_b64.encode("ascii"))
            calculated = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
            return hmac.compare_digest(calculated, expected)
        except Exception:
            return False

    if stored_hash == LEGACY_ADMIN_HASH and password == "admin123":
        return True

    return False


def _safe_user_dict(row_mapping) -> dict:
    user = dict(row_mapping)
    return {
        "id": user.get("id"),
        "email": user.get("email"),
        "name": user.get("name") or "",
        "role": "admin" if user.get("role") == "admin" else "user",
        "title": "Administrator" if user.get("role") == "admin" else "Analyst",
        "assigned_systems": user.get("assigned_systems") or [],
        "created_at": user.get("created_at"),
        "last_login": user.get("last_login"),
    }


def _count_admins(conn) -> int:
    result = conn.execute(text("SELECT COUNT(*) FROM users WHERE role = 'admin'"))
    row = result.fetchone()
    return int(row[0]) if row else 0


def _ensure_default_admin_password():
    try:
        with engine.begin() as conn:
            result = conn.execute(
                text("SELECT id, password_hash FROM users WHERE email = :email"),
                {"email": "admin@secops.io"},
            )
            row = result.fetchone()
            if not row:
                conn.execute(
                    text("""
                        INSERT INTO users (email, name, role, password_hash, created_at)
                        VALUES (:email, :name, :role, :password_hash, NOW())
                    """),
                    {
                        "email": "admin@secops.io",
                        "name": "Admin User",
                        "role": "admin",
                        "password_hash": _hash_password("admin123"),
                    },
                )
                return

            row_dict = dict(row._mapping)
            if row_dict.get("password_hash") == LEGACY_ADMIN_HASH:
                conn.execute(
                    text("""
                        UPDATE users
                        SET password_hash = :password_hash
                        WHERE id = :user_id
                    """),
                    {
                        "password_hash": _hash_password("admin123"),
                        "user_id": row_dict["id"],
                    },
                )
    except Exception:
        pass


_ensure_default_admin_password()


# ── Pydantic Models ─────────────────────────────────────────────────────────
class AgentReport(BaseModel):
    hostname: str
    ip_address: str
    os_name: str
    os_version: str
    kernel: str
    uptime: float
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    timestamp: str
    packages: Optional[List[dict]] = None
    ports: Optional[List[dict]] = None


class AgentPushPayload(BaseModel):
    system: dict
    resources: dict
    sbom: Optional[List[dict]] = None
    ports: Optional[List[dict]] = None
    reported_at: Optional[str] = None


class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str


class ResetPasswordRequest(BaseModel):
    password: str


class UserCreateRequest(BaseModel):
    name: str
    email: str
    password: str
    role: str = "user"
    assigned_systems: Optional[List[str]] = []


class UserUpdateRequest(BaseModel):
    name: str
    email: str
    role: str
    password: Optional[str] = None
    assigned_systems: Optional[List[str]] = []


def _normalize_report(payload: dict) -> dict:
    """Support both the current nested agent payload and the older flat payload."""
    if "system" in payload and "resources" in payload:
        system = payload.get("system", {})
        resources = payload.get("resources", {})
        reported_at = payload.get("reported_at") or system.get("timestamp") or datetime.utcnow().isoformat()
        return {
            "agent_id": system.get("agent_id") or system.get("hostname", "unknown"),
            "hostname": system.get("hostname", "unknown"),
            "ip_address": system.get("ip", ""),
            "os_name": system.get("os", ""),
            "os_version": system.get("platform", ""),
            "kernel": system.get("kernel", ""),
            "uptime": system.get("uptime_s", 0),
            "cpu_percent": resources.get("cpu_percent", 0),
            "memory_percent": resources.get("ram_percent", 0),
            "disk_percent": resources.get("disk_percent", 0),
            "timestamp": reported_at,
            "packages": payload.get("sbom", []) or [],
            "ports": payload.get("ports", []) or [],
        }

    report = AgentReport(**payload)
    report_dict = report.model_dump()
    report_dict["agent_id"] = report_dict["hostname"]
    return report_dict


DEFAULT_EXPECTED_REPORT_INTERVAL_SECONDS = 60
MIN_ONLINE_GRACE_SECONDS = 3
MAX_ONLINE_GRACE_SECONDS = 30
MIN_DEGRADED_GRACE_SECONDS = 10
MAX_DEGRADED_GRACE_SECONDS = 120
REPORT_INTERVAL_SAMPLES = 6


def _naive_utc(dt_value):
    if not dt_value:
        return None
    if dt_value.tzinfo is not None:
        return dt_value.astimezone(timezone.utc).replace(tzinfo=None)
    return dt_value


def _report_identity(agent_id: str | None, hostname: str | None, ip_address: str | None) -> str:
    ip_value = (ip_address or "").strip()
    if ip_value:
        return ip_value
    return (agent_id or hostname or "unknown").strip()


def _estimate_report_interval_seconds(conn, agent_key: str) -> float | None:
    if not agent_key:
        return None

    result = conn.execute(
        text("""
            SELECT timestamp
            FROM agent_reports
            WHERE COALESCE(agent_id, hostname) = :agent_key
            ORDER BY timestamp DESC
            LIMIT :sample_count
        """),
        {"agent_key": agent_key, "sample_count": REPORT_INTERVAL_SAMPLES},
    )
    timestamps = [_naive_utc(row[0]) for row in result.fetchall()]
    timestamps = [item for item in timestamps if item]

    if len(timestamps) < 2:
        return None

    deltas = []
    for current, previous in zip(timestamps, timestamps[1:]):
        delta = (current - previous).total_seconds()
        if delta > 0:
            deltas.append(delta)

    if not deltas:
        return None

    reliable_samples = sorted(deltas)[: max(1, min(4, len(deltas)))]
    return sum(reliable_samples) / len(reliable_samples)


def _system_status(last_seen, expected_interval_seconds: float | None = None) -> dict:
    if not last_seen:
        return {
            "status": "offline",
            "dot": "critical",
            "report_age_seconds": None,
            "expected_report_interval_seconds": expected_interval_seconds or DEFAULT_EXPECTED_REPORT_INTERVAL_SECONDS,
        }

    naive_last_seen = _naive_utc(last_seen)
    age_seconds = max(0.0, (datetime.utcnow() - naive_last_seen).total_seconds())
    expected = float(expected_interval_seconds or DEFAULT_EXPECTED_REPORT_INTERVAL_SECONDS)
    online_grace = min(max(expected * 2, MIN_ONLINE_GRACE_SECONDS), MAX_ONLINE_GRACE_SECONDS)
    degraded_grace = min(max(expected * 4, MIN_DEGRADED_GRACE_SECONDS), MAX_DEGRADED_GRACE_SECONDS)

    if age_seconds <= online_grace:
        status = "online"
        dot = "online"
    elif age_seconds <= degraded_grace:
        status = "degraded"
        dot = "warning"
    else:
        status = "offline"
        dot = "critical"

    return {
        "status": status,
        "dot": dot,
        "report_age_seconds": round(age_seconds, 2),
        "expected_report_interval_seconds": round(expected, 2),
    }


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get((severity or "").lower(), 0)


def _resource_findings(report_dict: dict) -> list[dict]:
    findings = []
    resource_rules = [
        ("cpu_percent", "CPU Usage", "CPU usage", 90, 75),
        ("memory_percent", "Memory Usage", "RAM usage", 90, 80),
        ("disk_percent", "Disk Usage", "Disk usage", 90, 80),
    ]

    for key, finding_type, label, high_mark, medium_mark in resource_rules:
        value = float(report_dict.get(key) or 0)
        severity = None
        if value >= high_mark:
            severity = "high"
        elif value >= medium_mark:
            severity = "medium"

        if severity:
            findings.append(
                {
                    "severity": severity,
                    "type": finding_type,
                    "description": f"{label} is at {round(value)}%, above the {medium_mark}% watch threshold",
                    "detected_at": report_dict.get("timestamp"),
                }
            )

    return findings


def _port_findings(ports: list[dict]) -> list[dict]:
    findings = []
    for port in ports:
        severity = (port.get("risk") or "low").lower()
        if severity not in {"critical", "high", "medium", "low"}:
            severity = "low"

        findings.append(
            {
                "severity": "high" if severity == "critical" else severity,
                "type": f"Open Port :{port.get('port', 'unknown')}",
                "description": (
                    f"Port {port.get('port', 'unknown')} ({port.get('protocol') or 'tcp'}) is open"
                    f" via {port.get('service') or 'unknown service'} with {severity} exposure"
                ),
                "detected_at": port.get("detected_at"),
            }
        )
    return findings


def _build_findings(report_dict: dict) -> list[dict]:
    findings = []

    for item in _resource_findings(report_dict):
        findings.append(
            {
                "agent_id": report_dict.get("agent_id"),
                "agent_key": report_dict.get("agent_key") or report_dict.get("agent_id") or report_dict.get("hostname"),
                "hostname": report_dict.get("hostname"),
                "severity": item["severity"],
                "type": item["type"],
                "description": item["description"],
                "detectedAt": item["detected_at"],
            }
        )

    for item in _port_findings(report_dict.get("ports", [])):
        findings.append(
            {
                "agent_id": report_dict.get("agent_id"),
                "agent_key": report_dict.get("agent_key") or report_dict.get("agent_id") or report_dict.get("hostname"),
                "hostname": report_dict.get("hostname"),
                "severity": item["severity"],
                "type": item["type"],
                "description": item["description"],
                "detectedAt": item["detected_at"] or report_dict.get("timestamp"),
            }
        )

    findings.sort(
        key=lambda item: (
            _severity_rank(item.get("severity")),
            item.get("detectedAt") or "",
        ),
        reverse=True,
    )
    return findings


def _suggest_lts_version(pkg: dict) -> str | None:
    name = (pkg.get("name") or "").lower()
    latest = pkg.get("latest_version")
    manager = (pkg.get("manager") or pkg.get("package_manager") or "").lower()

    if latest:
        return str(latest)
    if name == "docker-compose":
        return "Docker Compose v2 plugin"
    if name in {"node", "nodejs"}:
        return "Node.js 22.x LTS"
    if name == "nginx":
        return "nginx stable/LTS package for Ubuntu 24.04"
    if name == "openssl":
        return "OpenSSL 3.x LTS-compatible stream"
    if name in {"grafana", "docker.io", "ansible", "ansible-core"} and manager == "dpkg":
        return "Ubuntu 24.04 LTS supported package stream"
    return None


# ── API Routes ───────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    """Health check endpoint"""
    return {"status": "healthy", "service": "SecOps Agent API", "version": "1.0.0"}


@app.get("/api/health")
async def health_check():
    """Detailed health check with database connectivity"""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        db_status = f"error: {str(e)}"
    
    return {
        "status": "healthy",
        "database": db_status,
        "timestamp": datetime.utcnow().isoformat()
    }


@app.post("/api/auth/login")
async def login(payload: LoginRequest):
    try:
        email = payload.email.strip().lower()
        with engine.begin() as conn:
            result = conn.execute(
                text("""
                    SELECT id, email, name, role, password_hash, created_at, last_login
                    FROM users
                    WHERE lower(email) = :email
                """),
                {"email": email},
            )
            row = result.fetchone()
            if not row:
                raise HTTPException(status_code=401, detail="Invalid email or password")

            row_dict = dict(row._mapping)
            if not _verify_password(payload.password, row_dict.get("password_hash")):
                raise HTTPException(status_code=401, detail="Invalid email or password")

            conn.execute(
                text("UPDATE users SET last_login = NOW() WHERE id = :user_id"),
                {"user_id": row_dict["id"]},
            )

            if row_dict.get("password_hash") == LEGACY_ADMIN_HASH:
                conn.execute(
                    text("UPDATE users SET password_hash = :password_hash WHERE id = :user_id"),
                    {"password_hash": _hash_password(payload.password), "user_id": row_dict["id"]},
                )

            refreshed = conn.execute(
                text("""
                    SELECT id, email, name, role, assigned_systems, created_at, last_login
                    FROM users
                    WHERE id = :user_id
                """),
                {"user_id": row_dict["id"]},
            ).fetchone()

        return {"token": secrets.token_urlsafe(24), "user": _safe_user_dict(refreshed._mapping)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to sign in: {str(e)}")


@app.post("/api/auth/register")
async def register(payload: RegisterRequest):
    try:
        email = payload.email.strip().lower()
        with engine.begin() as conn:
            existing = conn.execute(
                text("SELECT id FROM users WHERE lower(email) = :email"),
                {"email": email},
            ).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="A user with this email already exists")

            created = conn.execute(
                text("""
                    INSERT INTO users (email, name, role, password_hash, created_at)
                    VALUES (:email, :name, 'user', :password_hash, NOW())
                    RETURNING id, email, name, role, created_at, last_login
                """),
                {
                    "email": email,
                    "name": payload.name.strip(),
                    "password_hash": _hash_password(payload.password),
                },
            ).fetchone()

        return {"token": secrets.token_urlsafe(24), "user": _safe_user_dict(created._mapping)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to register user: {str(e)}")


@app.post("/api/auth/reset-password")
async def reset_password(payload: ResetPasswordRequest):
    try:
        with engine.begin() as conn:
            admin_user = conn.execute(
                text("SELECT id FROM users WHERE role = 'admin' ORDER BY created_at ASC LIMIT 1")
            ).fetchone()
            if not admin_user:
                raise HTTPException(status_code=404, detail="Admin account not found")

            conn.execute(
                text("UPDATE users SET password_hash = :password_hash WHERE id = :user_id"),
                {
                    "password_hash": _hash_password(payload.password),
                    "user_id": admin_user._mapping["id"],
                },
            )

        return {"status": "password updated"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to reset password: {str(e)}")


@app.get("/api/users")
async def get_users():
    try:
        with engine.connect() as conn:
            result = conn.execute(
                text("""
                    SELECT id, email, name, role, assigned_systems, created_at, last_login
                    FROM users
                    ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, lower(name), lower(email)
                """)
            )
            return [_safe_user_dict(row._mapping) for row in result]
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch users: {str(e)}")


@app.post("/api/users")
async def create_user(payload: UserCreateRequest):
    try:
        role = "admin" if payload.role == "admin" else "user"
        email = payload.email.strip().lower()
        with engine.begin() as conn:
            existing = conn.execute(
                text("SELECT id FROM users WHERE lower(email) = :email"),
                {"email": email},
            ).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="A user with this email already exists")

            created = conn.execute(
                text("""
                    INSERT INTO users (email, name, role, password_hash, assigned_systems, created_at)
                    VALUES (:email, :name, :role, :password_hash, :assigned_systems::jsonb, NOW())
                    RETURNING id, email, name, role, assigned_systems, created_at, last_login
                """),
                {
                    "email": email,
                    "name": payload.name.strip(),
                    "role": role,
                    "password_hash": _hash_password(payload.password),
                    "assigned_systems": json.dumps(payload.assigned_systems or []),
                },
            ).fetchone()

        return _safe_user_dict(created._mapping)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create user: {str(e)}")


@app.put("/api/users/{user_id}")
async def update_user(user_id: int, payload: UserUpdateRequest):
    try:
        role = "admin" if payload.role == "admin" else "user"
        email = payload.email.strip().lower()
        with engine.begin() as conn:
            current = conn.execute(
                text("""
                    SELECT id, email, name, role, password_hash, created_at, last_login
                    FROM users
                    WHERE id = :user_id
                """),
                {"user_id": user_id},
            ).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="User not found")

            duplicate = conn.execute(
                text("SELECT id FROM users WHERE lower(email) = :email AND id <> :user_id"),
                {"email": email, "user_id": user_id},
            ).fetchone()
            if duplicate:
                raise HTTPException(status_code=409, detail="A user with this email already exists")

            current_dict = dict(current._mapping)
            if current_dict.get("role") == "admin" and role != "admin" and _count_admins(conn) <= 1:
                raise HTTPException(status_code=400, detail="At least one admin account must remain")

            password_hash = current_dict.get("password_hash")
            if payload.password:
                password_hash = _hash_password(payload.password)

            updated = conn.execute(
                text("""
                    UPDATE users
                    SET email = :email,
                        name = :name,
                        role = :role,
                        password_hash = :password_hash,
                        assigned_systems = :assigned_systems::jsonb
                    WHERE id = :user_id
                    RETURNING id, email, name, role, assigned_systems, created_at, last_login
                """),
                {
                    "user_id": user_id,
                    "email": email,
                    "name": payload.name.strip(),
                    "role": role,
                    "password_hash": password_hash,
                    "assigned_systems": json.dumps(payload.assigned_systems or []),
                },
            ).fetchone()

        return _safe_user_dict(updated._mapping)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update user: {str(e)}")


@app.delete("/api/users/{user_id}")
async def delete_user(user_id: int):
    try:
        with engine.begin() as conn:
            current = conn.execute(
                text("SELECT id, role FROM users WHERE id = :user_id"),
                {"user_id": user_id},
            ).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="User not found")

            current_dict = dict(current._mapping)
            if current_dict.get("role") == "admin" and _count_admins(conn) <= 1:
                raise HTTPException(status_code=400, detail="At least one admin account must remain")

            conn.execute(text("DELETE FROM users WHERE id = :user_id"), {"user_id": user_id})

        return {"status": "deleted"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete user: {str(e)}")


# ── Agent Data Endpoints ───────────────────────────────────────────────────

@app.post("/api/agent/report")
async def receive_agent_report(payload: dict):
    """Receive and store agent report data"""
    try:
        report = _normalize_report(payload)
        with engine.begin() as conn:
            agent_id = report.get("agent_id") or report["hostname"]
            report_timestamp = report.get("timestamp") or datetime.utcnow().isoformat()
            conn.execute(
                text("""
                    UPDATE agent_reports
                    SET agent_id = :agent_id
                    WHERE hostname = :hostname
                      AND agent_id IS NULL
                """),
                {"agent_id": agent_id, "hostname": report["hostname"]},
            )
            existing_report = conn.execute(
                text("""
                    SELECT id
                    FROM agent_reports
                    WHERE COALESCE(agent_id, hostname) = :agent_key
                    ORDER BY timestamp DESC, id DESC
                    LIMIT 1
                """),
                {"agent_key": agent_id},
            ).fetchone()

            if not existing_report:
                existing_report = conn.execute(
                    text("""
                        SELECT id
                        FROM agent_reports
                        WHERE lower(hostname) = :hostname
                          AND lower(os_name) = :os_name
                          AND lower(os_version) = :os_version
                        ORDER BY timestamp DESC, id DESC
                        LIMIT 1
                    """),
                    {
                        "hostname": (report.get("hostname") or "").strip().lower(),
                        "os_name": (report.get("os_name") or "").strip().lower(),
                        "os_version": (report.get("os_version") or "").strip().lower(),
                    },
                ).fetchone()

            if existing_report:
                report_id = existing_report[0]
                conn.execute(
                    text("""
                        UPDATE agent_reports
                        SET agent_id = :agent_id,
                            hostname = :hostname,
                            ip_address = :ip_address,
                            os_name = :os_name,
                            os_version = :os_version,
                            kernel = :kernel,
                            uptime = :uptime,
                            cpu_percent = :cpu_percent,
                            memory_percent = :memory_percent,
                            disk_percent = :disk_percent,
                            timestamp = :timestamp
                        WHERE id = :report_id
                    """),
                    {
                        "report_id": report_id,
                        "agent_id": agent_id,
                        "hostname": report["hostname"],
                        "ip_address": report["ip_address"],
                        "os_name": report["os_name"],
                        "os_version": report["os_version"],
                        "kernel": report["kernel"],
                        "uptime": report["uptime"],
                        "cpu_percent": report["cpu_percent"],
                        "memory_percent": report["memory_percent"],
                        "disk_percent": report["disk_percent"],
                        "timestamp": report_timestamp,
                    },
                )
                conn.execute(text("DELETE FROM packages WHERE report_id = :report_id"), {"report_id": report_id})
                conn.execute(text("DELETE FROM agent_ports WHERE report_id = :report_id"), {"report_id": report_id})
            else:
                result = conn.execute(
                    text("""
                        INSERT INTO agent_reports 
                        (agent_id, hostname, ip_address, os_name, os_version, kernel, uptime,
                         cpu_percent, memory_percent, disk_percent, timestamp)
                        VALUES (:agent_id, :hostname, :ip_address, :os_name, :os_version, :kernel, :uptime,
                                :cpu_percent, :memory_percent, :disk_percent, :timestamp)
                        RETURNING id
                    """),
                    {
                        "agent_id": agent_id,
                        "hostname": report["hostname"],
                        "ip_address": report["ip_address"],
                        "os_name": report["os_name"],
                        "os_version": report["os_version"],
                        "kernel": report["kernel"],
                        "uptime": report["uptime"],
                        "cpu_percent": report["cpu_percent"],
                        "memory_percent": report["memory_percent"],
                        "disk_percent": report["disk_percent"],
                        "timestamp": report_timestamp,
                    }
                )
                report_id = result.fetchone()[0]

            conn.execute(
                text("""
                    DELETE FROM agent_reports
                    WHERE id <> :report_id
                      AND (
                        COALESCE(agent_id, hostname) = :agent_key
                        OR (
                          lower(hostname) = :hostname
                          AND lower(os_name) = :os_name
                          AND lower(os_version) = :os_version
                        )
                      )
                """),
                {
                    "agent_key": agent_id,
                    "report_id": report_id,
                    "hostname": (report.get("hostname") or "").strip().lower(),
                    "os_name": (report.get("os_name") or "").strip().lower(),
                    "os_version": (report.get("os_version") or "").strip().lower(),
                }
            )
            
            if report["packages"]:
                for pkg in report["packages"]:
                    conn.execute(
                        text("""
                            INSERT INTO packages (
                                report_id, name, version, package_manager, outdated, latest_version, lts_version
                            )
                            VALUES (
                                :report_id, :name, :version, :package_manager, :outdated, :latest_version, :lts_version
                            )
                        """),
                        {
                            "report_id": report_id,
                            "name": pkg.get("name", ""),
                            "version": pkg.get("version", ""),
                            "package_manager": pkg.get("package_manager", pkg.get("manager", "")),
                            "outdated": bool(pkg.get("outdated", False)),
                            "latest_version": pkg.get("latest_version"),
                            "lts_version": _suggest_lts_version(pkg),
                        }
                    )
            
            if report["ports"]:
                for port in report["ports"]:
                    conn.execute(
                        text("""
                            INSERT INTO agent_ports (report_id, port, protocol, service, risk)
                            VALUES (:report_id, :port, :protocol, :service, :risk)
                        """),
                        {
                            "report_id": report_id,
                            "port": port.get("port", 0),
                            "protocol": port.get("protocol", port.get("proto", "")),
                            "service": port.get("service", port.get("process", "")),
                            "risk": port.get("risk", "unknown")
                        }
                    )
        
        return {"status": "success", "report_id": report_id}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to store report: {str(e)}")


@app.get("/api/agents")
async def get_all_agents():
    """Get all unique agents that have reported"""
    try:
        with engine.connect() as conn:
            result = conn.execute(
                text("""
                    SELECT DISTINCT ON (system_signature)
                           COALESCE(agent_id, hostname) AS agent_key,
                           agent_id,
                           hostname,
                           ip_address,
                           os_name,
                           os_version,
                           kernel,
                           uptime,
                           cpu_percent,
                           memory_percent,
                           disk_percent,
                           timestamp AS last_seen
                    FROM (
                        SELECT *,
                               concat_ws('|', lower(hostname), lower(os_name), lower(os_version)) AS system_signature
                        FROM agent_reports
                    ) AS latest_reports
                    ORDER BY system_signature, timestamp DESC, id DESC
                """)
            )
            agents = []
            for row in result:
                agent = dict(row._mapping)
                expected_interval = _estimate_report_interval_seconds(conn, agent.get("agent_key"))
                agent.update(_system_status(agent.get("last_seen"), expected_interval))
                agents.append(agent)

            agents.sort(key=lambda item: item.get("last_seen") or datetime.min, reverse=True)
        return agents
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch agents: {str(e)}")


@app.get("/api/agents/{agent_key}")
async def get_agent_details(agent_key: str):
    """Get detailed information for a specific agent"""
    try:
        with engine.connect() as conn:
            # Get latest report
            result = conn.execute(
                text("""
                    SELECT * FROM agent_reports
                    WHERE COALESCE(agent_id, hostname) = :agent_key
                    ORDER BY timestamp DESC
                    LIMIT 1
                """),
                {"agent_key": agent_key}
            )
            report = result.fetchone()
            
            if not report:
                raise HTTPException(status_code=404, detail="Agent not found")
            
            report_dict = dict(report._mapping)
            report_dict["agent_key"] = report_dict.get("agent_id") or report_dict.get("hostname")
            expected_interval = _estimate_report_interval_seconds(conn, report_dict["agent_key"])
            
            # Get packages
            pkg_result = conn.execute(
                text("""
                    SELECT * FROM packages
                    WHERE report_id = :report_id
                """),
                {"report_id": report_dict["id"]}
            )
            report_dict["packages"] = [dict(row._mapping) for row in pkg_result]
            
            # Get ports
            port_result = conn.execute(
                text("""
                    SELECT * FROM agent_ports
                    WHERE report_id = :report_id
                    ORDER BY risk DESC, port ASC
                """),
                {"report_id": report_dict["id"]}
            )
            report_dict["ports"] = [dict(row._mapping) for row in port_result]
            report_dict.update(_system_status(report_dict.get("timestamp"), expected_interval))
            report_dict["last_seen"] = report_dict.get("timestamp")
            report_dict["findings"] = _build_findings(report_dict)
            
        return report_dict
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch agent details: {str(e)}")


@app.get("/api/metrics")
async def get_metrics():
    """Get aggregated metrics from all agents"""
    try:
        with engine.connect() as conn:
            # CPU stats
            cpu_result = conn.execute(
                text("""
                    SELECT AVG(cpu_percent) as avg_cpu, MAX(cpu_percent) as max_cpu,
                           MIN(cpu_percent) as min_cpu
                    FROM agent_reports
                    WHERE timestamp > NOW() - INTERVAL '24 hours'
                """)
            )
            cpu_row = cpu_result.fetchone()
            cpu_stats = dict(cpu_row._mapping) if cpu_row else {}
            
            # Memory stats
            mem_result = conn.execute(
                text("""
                    SELECT AVG(memory_percent) as avg_memory, MAX(memory_percent) as max_memory,
                           MIN(memory_percent) as min_memory
                    FROM agent_reports
                    WHERE timestamp > NOW() - INTERVAL '24 hours'
                """)
            )
            mem_row = mem_result.fetchone()
            mem_stats = dict(mem_row._mapping) if mem_row else {}
            
            # Disk stats
            disk_result = conn.execute(
                text("""
                    SELECT AVG(disk_percent) as avg_disk, MAX(disk_percent) as max_disk,
                           MIN(disk_percent) as min_disk
                    FROM agent_reports
                    WHERE timestamp > NOW() - INTERVAL '24 hours'
                """)
            )
            disk_row = disk_result.fetchone()
            disk_stats = dict(disk_row._mapping) if disk_row else {}
            
            # Agent count
            count_result = conn.execute(
                text("SELECT COUNT(DISTINCT COALESCE(agent_id, hostname)) as agent_count FROM agent_reports")
            )
            count_row = count_result.fetchone()
            agent_count = count_row[0] if count_row else 0
            
            risk_result = conn.execute(
                text("""
                    SELECT COUNT(*) as high_risk_count
                    FROM agent_ports ap
                    JOIN agent_reports ar ON ar.id = ap.report_id
                    WHERE ap.risk IN ('critical', 'high')
                      AND ar.timestamp > NOW() - INTERVAL '24 hours'
                """)
            )
            risk_row = risk_result.fetchone()
            high_risk_ports = risk_row[0] if risk_row else 0
            
        return {
            "cpu": cpu_stats,
            "memory": mem_stats,
            "disk": disk_stats,
            "total_agents": agent_count,
            "high_risk_ports": high_risk_ports
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch metrics: {str(e)}")


@app.get("/api/findings")
async def get_findings():
    """Get derived findings from the latest report for each agent."""
    try:
        with engine.connect() as conn:
            result = conn.execute(
                text("""
                    SELECT DISTINCT ON (system_signature)
                           *,
                           COALESCE(agent_id, hostname) AS agent_key
                    FROM (
                        SELECT *,
                               concat_ws('|', lower(hostname), lower(os_name), lower(os_version)) AS system_signature
                        FROM agent_reports
                    ) AS latest_reports
                    ORDER BY system_signature, timestamp DESC, id DESC
                """)
            )
            latest_reports = [dict(row._mapping) for row in result]

            findings = []
            for report_dict in latest_reports:
                port_result = conn.execute(
                    text("""
                        SELECT *
                        FROM agent_ports
                        WHERE report_id = :report_id
                        ORDER BY port ASC
                    """),
                    {"report_id": report_dict["id"]}
                )
                report_dict["ports"] = [dict(row._mapping) for row in port_result]
                findings.extend(_build_findings(report_dict))

        findings.sort(
            key=lambda item: (
                _severity_rank(item.get("severity")),
                item.get("detectedAt") or "",
            ),
            reverse=True,
        )
        return findings
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch findings: {str(e)}")

@app.post("/api/ai/recommendation")
async def get_ai_recommendation(request: AIRecommendationRequest):

    threat_data = f"""
Hostname: {request.hostname}
Issue Type: {request.issue_type}
Severity: {request.severity}
Description: {request.description}
Port: {request.port}
Service: {request.service}
Software: {request.software}
Version: {request.version}
"""

    result = generate_security_recommendation(threat_data)

    return result


# ── Frontend Static Files ───────────────────────────────────────────────────

# Note: In production, you'd build the React app and serve static files
# For development, the frontend runs separately on port 3000

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
