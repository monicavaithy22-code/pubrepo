-- SecOps Database Schema
-- Auto-runs when PostgreSQL container starts for the first time

-- Systems table (registered endpoints)
CREATE TABLE IF NOT EXISTS systems (
    id           SERIAL PRIMARY KEY,
    hostname     VARCHAR(255) UNIQUE NOT NULL,
    ip           VARCHAR(45),
    os           VARCHAR(255),
    kernel       VARCHAR(255),
    arch         VARCHAR(50),
    platform     VARCHAR(50),
    uptime_s     BIGINT,
    cpu_percent  FLOAT,
    ram_percent  FLOAT,
    ram_used_gb  FLOAT,
    ram_total_gb FLOAT,
    disk_percent FLOAT,
    disk_used_gb FLOAT,
    disk_total_gb FLOAT,
    status       VARCHAR(20) DEFAULT 'online',
    last_seen    TIMESTAMP DEFAULT NOW(),
    created_at   TIMESTAMP DEFAULT NOW()
);

-- SBOM table (installed packages per system)
CREATE TABLE IF NOT EXISTS sbom (
    id          SERIAL PRIMARY KEY,
    system_id   INTEGER REFERENCES systems(id) ON DELETE CASCADE,
    hostname    VARCHAR(255),
    name        VARCHAR(255),
    version     VARCHAR(255),
    manager     VARCHAR(50),
    status      VARCHAR(20) DEFAULT 'unknown',
    severity    VARCHAR(20) DEFAULT 'none',
    cve_id      VARCHAR(50),
    description TEXT,
    detected_at TIMESTAMP DEFAULT NOW()
);

-- Ports table (open ports per system)
CREATE TABLE IF NOT EXISTS ports (
    id          SERIAL PRIMARY KEY,
    system_id   INTEGER REFERENCES systems(id) ON DELETE CASCADE,
    hostname    VARCHAR(255),
    port        INTEGER,
    proto       VARCHAR(10),
    process     VARCHAR(255),
    risk        VARCHAR(20) DEFAULT 'low',
    detected_at TIMESTAMP DEFAULT NOW()
);

-- Vulnerabilities table (enriched findings)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          SERIAL PRIMARY KEY,
    system_id   INTEGER REFERENCES systems(id) ON DELETE CASCADE,
    hostname    VARCHAR(255),
    severity    VARCHAR(20),
    type        VARCHAR(50),
    description TEXT,
    package     VARCHAR(255),
    port        INTEGER,
    cve_id      VARCHAR(50),
    status      VARCHAR(20) DEFAULT 'open',
    detected_at TIMESTAMP DEFAULT NOW(),
    resolved_at TIMESTAMP
);

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id           SERIAL PRIMARY KEY,
    email        VARCHAR(255) UNIQUE NOT NULL,
    name         VARCHAR(255),
    role         VARCHAR(20) DEFAULT 'user',
    password_hash VARCHAR(255),
    created_at   TIMESTAMP DEFAULT NOW(),
    last_login   TIMESTAMP
);

-- Agent tokens table
CREATE TABLE IF NOT EXISTS agent_tokens (
    id         SERIAL PRIMARY KEY,
    token      VARCHAR(255) UNIQUE NOT NULL,
    hostname   VARCHAR(255),
    created_at TIMESTAMP DEFAULT NOW(),
    active     BOOLEAN DEFAULT TRUE
);

-- Indexes for fast queries
CREATE INDEX IF NOT EXISTS idx_sbom_hostname    ON sbom(hostname);
CREATE INDEX IF NOT EXISTS idx_ports_hostname   ON ports(hostname);
CREATE INDEX IF NOT EXISTS idx_vulns_hostname   ON vulnerabilities(hostname);
CREATE INDEX IF NOT EXISTS idx_vulns_severity   ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_systems_hostname ON systems(hostname);

-- Default admin user (password: admin123 — change this!)
INSERT INTO users (email, name, role, password_hash)
VALUES (
    'admin@secops.io',
    'Admin User',
    'admin',
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4oA3BHdmmy'
) ON CONFLICT DO NOTHING;

-- Default agent token for testing
INSERT INTO agent_tokens (token, hostname)
VALUES ('test-token-123', 'default')
ON CONFLICT DO NOTHING;

-- ── FastAPI Backend Tables ───────────────────────────────────
-- Agent reports table (for FastAPI backend)
CREATE TABLE IF NOT EXISTS agent_reports (
    id            SERIAL PRIMARY KEY,
    agent_id      VARCHAR(255),
    hostname      VARCHAR(255) NOT NULL,
    ip_address    VARCHAR(45),
    os_name       VARCHAR(255),
    os_version    VARCHAR(255),
    kernel        VARCHAR(255),
    uptime        FLOAT,
    cpu_percent   FLOAT,
    memory_percent FLOAT,
    disk_percent  FLOAT,
    timestamp     TIMESTAMP DEFAULT NOW()
);

-- Packages table (for FastAPI backend)
CREATE TABLE IF NOT EXISTS packages (
    id              SERIAL PRIMARY KEY,
    report_id       INTEGER REFERENCES agent_reports(id) ON DELETE CASCADE,
    name            VARCHAR(255),
    version         VARCHAR(255),
    package_manager VARCHAR(50)
);

-- Ports table (for FastAPI backend - separate from existing ports)
CREATE TABLE IF NOT EXISTS agent_ports (
    id          SERIAL PRIMARY KEY,
    report_id   INTEGER REFERENCES agent_reports(id) ON DELETE CASCADE,
    port        INTEGER,
    protocol    VARCHAR(10),
    service     VARCHAR(255),
    risk        VARCHAR(20) DEFAULT 'unknown'
);

-- Indexes for FastAPI tables
CREATE INDEX IF NOT EXISTS idx_agent_reports_hostname ON agent_reports(hostname);
CREATE INDEX IF NOT EXISTS idx_agent_reports_agent_id ON agent_reports(agent_id);
CREATE INDEX IF NOT EXISTS idx_agent_reports_timestamp ON agent_reports(timestamp);
CREATE INDEX IF NOT EXISTS idx_packages_report_id ON packages(report_id);
CREATE INDEX IF NOT EXISTS idx_agent_ports_report_id ON agent_ports(report_id);
CREATE INDEX IF NOT EXISTS idx_agent_ports_risk ON agent_ports(risk);
