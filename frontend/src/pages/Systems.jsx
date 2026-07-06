import { useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeftIcon,
  ArrowUpIcon,
  ChevronRightIcon,
  ClockIcon,
  CpuIcon,
  CubeIcon,
  GlobeIcon,
  MemoryIcon,
  AlertIcon,
  ServerIcon,
} from '../components/Icons';

import {
  getStoredUser,
  getSystemVulnerabilities,
  getSystemVulnerabilityCount,
  getVisibleSystems,
  severityCounts,
} from '../data/secopsData';

import { fetchAgentDetails, useLiveAgentData } from '../hooks/useLiveAgentData';

function percent(value) {
  return `${Math.round(value ?? 0)}%`;
}

function toUtcDate(value) {
  if (!value) {
    return null;
  }

  const normalized = /[zZ]|[+-]\d{2}:\d{2}$/.test(value)
    ? value
    : `${value}Z`;

  const parsed = new Date(normalized);

  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function formatLastSeen(value) {
  const parsed = toUtcDate(value);

  return parsed
    ? new Intl.DateTimeFormat(undefined, {
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        second: '2-digit',
        hour12: true,
      }).format(parsed)
    : 'Unknown';
}

function formatUptime(seconds) {
  const total = Math.max(0, Math.floor(seconds ?? 0));

  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);

  return `${days}d ${hours}h ${minutes}m`;
}

/* =========================================================
   LTS / STABLE VERSION SUGGESTIONS
========================================================= */

function inferLtsSuggestion(item) {
  if (item.lts_version) {
    return item.lts_version;
  }

  const name = (item.name || '').toLowerCase();

  if (name.includes('node')) {
    return '22.x LTS';
  }

  if (name.includes('python')) {
    return 'Python 3.12 LTS';
  }

  if (name.includes('docker')) {
    return 'Docker Stable';
  }

  if (name.includes('nginx')) {
    return 'nginx stable';
  }

  if (name.includes('git')) {
    return 'Latest stable Git';
  }

  if (name.includes('java')) {
    return 'Java 21 LTS';
  }

  return 'Check vendor stable/LTS release';
}

/* =========================================================
   SOFTWARE VULNERABILITY DETECTION
========================================================= */

function detectSoftwareVulnerability(item) {
  const name = (item.name || '').toLowerCase();
  const version = (item.version || '').toLowerCase();

  if (name.includes('openssl') && version.startsWith('1.0')) {
    return {
      severity: 'high',
      cve: 'CVE-2023-0286',
      description: 'Legacy OpenSSL version contains known security issues.',
      fix: 'Upgrade to OpenSSL 3.x stable release.',
    };
  }

  if (name.includes('apache') && version.startsWith('2.4.49')) {
    return {
      severity: 'critical',
      cve: 'CVE-2021-41773',
      description: 'Apache path traversal vulnerability detected.',
      fix: 'Upgrade Apache immediately.',
    };
  }

  if (name.includes('log4j') && version.startsWith('2.')) {
    return {
      severity: 'critical',
      cve: 'CVE-2021-44228',
      description: 'Log4Shell vulnerability detected.',
      fix: 'Upgrade Log4j to latest secure version.',
    };
  }

  if (item.outdated) {
    return {
      severity: 'medium',
      cve: 'OUTDATED_SOFTWARE',
      description: 'Software is outdated and may contain unpatched security vulnerabilities.',
      fix: `Upgrade to ${inferLtsSuggestion(item)}`,
    };
  }

  return null;
}

function SystemOverviewPanel({ system }) {
  return (
    <section className="panel hero-panel">
      <div className="system-hero-top">
        <div>
          <div className="system-hero-title">
            <span className="mono system-name">{system.hostname}</span>

            <span className={`system-state ${system.status}`}>
              {system.status === 'online'
                ? 'Online'
                : system.status === 'degraded'
                ? 'Degraded'
                : 'Offline'}
            </span>
          </div>

          <div className="system-hero-meta">
            <span>
              <GlobeIcon className="tiny-icon" /> {system.ip_address}
            </span>

            <span>
              {system.os_name} {system.os_version}
            </span>

            <span>
              <ClockIcon className="tiny-icon" /> Last seen:{' '}
              {formatLastSeen(system.last_seen)}
            </span>
          </div>
        </div>
      </div>

      <div className="resource-grid">
        <div className="resource-track">
          <div className="resource-label">
            <CpuIcon className="tiny-icon" /> CPU{' '}
            <span>{percent(system.cpu_percent)}</span>
          </div>

          <div className="progress-bar">
            <div
              className="progress-fill"
              style={{ width: percent(system.cpu_percent) }}
            />
          </div>
        </div>

        <div className="resource-track">
          <div className="resource-label">
            <MemoryIcon className="tiny-icon" /> RAM{' '}
            <span>{percent(system.memory_percent)}</span>
          </div>

          <div className="progress-bar">
            <div
              className="progress-fill"
              style={{ width: percent(system.memory_percent) }}
            />
          </div>
        </div>
      </div>

      <div className="resource-grid dashboard-secondary-grid">
        <div className="resource-track">
          <div className="resource-label">
            Disk <span>{percent(system.disk_percent)}</span>
          </div>

          <div className="progress-bar">
            <div
              className="progress-fill"
              style={{ width: percent(system.disk_percent) }}
            />
          </div>
        </div>

        <div className="resource-track">
          <div className="resource-label">
            Uptime <span>{formatUptime(system.uptime)}</span>
          </div>
        </div>
      </div>
    </section>
  );
}

function DetailMenu({ activeSection, onChange, counts }) {
  const items = [
    {
      key: 'vulnerabilities',
      label: 'Vulnerabilities',
      count: counts.vulnerabilities,
      icon: AlertIcon,
    },
    {
      key: 'software',
      label: 'Installed Software',
      count: counts.software,
      icon: CubeIcon,
    },
    {
      key: 'ports',
      label: 'Open Ports',
      count: counts.ports,
      icon: ServerIcon,
    },
  ];

  return (
    <section className="menu-card-grid">
      {items.map((item) => {
        const Icon = item.icon;

        return (
          <button
            type="button"
            key={item.key}
            className={`menu-card ${
              activeSection === item.key ? 'active' : ''
            }`}
            onClick={() => onChange(item.key)}
          >
            <div className="menu-card-head">
              <Icon className="menu-card-icon" />
              <span>{item.label}</span>
            </div>

            <div className="menu-card-value">{item.count}</div>
          </button>
        );
      })}
    </section>
  );
}

function SystemList({
  systems,
  findings,
  selectedSystemKey,
  highlightedSystemKeys,
  onSelect,
}) {
  return (
    <div className="systems-stack">
      {systems.map((system) => {
        const systemKey =
          system.agent_key || system.agent_id || system.hostname;

        const vulnCount = getSystemVulnerabilityCount(
          systemKey,
          findings,
        );

        const highlighted =
          highlightedSystemKeys?.has(systemKey);

        return (
          <button
            type="button"
            key={systemKey}
            className={`system-row-card ${
              selectedSystemKey === systemKey ? 'selected' : ''
            } ${highlighted ? 'highlighted' : ''}`}
            onClick={() => onSelect(systemKey)}
          >
            <div className={`status-dot ${system.dot}`} />

            <div className="system-row-main">
              <div className="system-row-title">
                <span className="mono strong">
                  {system.hostname}
                </span>

                <span>{system.ip_address}</span>
              </div>

              <div className="system-row-subtitle">
                {system.os_name} {system.os_version}
              </div>
            </div>

            <div className="system-metric">
              <CpuIcon className="mini-icon" />{' '}
              {percent(system.cpu_percent)}
            </div>

            <div className="system-metric">
              <MemoryIcon className="mini-icon" />{' '}
              {percent(system.memory_percent)}
            </div>

            <div className="vuln-badge">
              {vulnCount
                ? `${vulnCount} vuln${
                    vulnCount > 1 ? 's' : ''
                  }`
                : '0 vulns'}
            </div>

            <ChevronRightIcon className="chevron-icon" />
          </button>
        );
      })}
    </div>
  );
}

function SystemDetail({ system }) {
  const [activeSection, setActiveSection] =
    useState('vulnerabilities');

  const systemKey =
    system.agent_key || system.agent_id || system.hostname;

  const vulnerabilities = system.findings?.length
    ? system.findings
    : getSystemVulnerabilities(systemKey);

  const software = system.packages?.length
    ? system.packages
    : [];

  const ports = system.ports?.length
    ? system.ports
    : [];

  const softwareVulnerabilities = software
    .map((item) => ({
      software: item,
      vulnerability: detectSoftwareVulnerability(item),
    }))
    .filter((item) => item.vulnerability);

  const counts = severityCounts(vulnerabilities);

  const outdatedSoftware = software.filter((item) => {
  const vuln = detectSoftwareVulnerability(item);

  return item.outdated || vuln;
});

  return (
    <div className="page system-detail-page">
      <Link to="/systems" className="back-link">
        <ArrowLeftIcon className="back-icon" />
        <span>Back</span>
      </Link>

      <SystemOverviewPanel system={system} />

      <DetailMenu
        activeSection={activeSection}
        onChange={setActiveSection}
        counts={{
          vulnerabilities:
            vulnerabilities.length +
            softwareVulnerabilities.length,
          software: software.length,
          ports: ports.length,
        }}
      />

      {/* =========================================================
          VULNERABILITIES
      ========================================================= */}

      {activeSection === 'vulnerabilities' ? (
        <section className="panel">
          <div className="section-title">
            Vulnerabilities (
            {vulnerabilities.length +
              softwareVulnerabilities.length}
            )
          </div>

          <div className="detail-card-list">

            {softwareVulnerabilities.map((item) => (
              <div
                className="detail-item-card"
                key={`${item.software.name}-${item.software.version}`}
              >
                <div className="detail-item-top">
                  <span className="mono muted">
                    {item.vulnerability.cve}
                  </span>

                  <span
                    className={`severity-pill ${item.vulnerability.severity}`}
                  >
                    {item.vulnerability.severity}
                  </span>
                </div>

                <div className="detail-item-text">
                  <strong>{item.software.name}</strong>{' '}
                  {item.software.version}
                </div>

                <div className="detail-item-text">
                  {item.vulnerability.description}
                </div>

                <div className="detail-item-text">
                  Recommended Fix:{' '}
                  <span className="mono">
                    {item.vulnerability.fix}
                  </span>
                </div>
              </div>
            ))}

            {vulnerabilities.map((item) => (
              <div
                className="detail-item-card"
                key={`${item.hostname}-${item.type}-${item.description}`}
              >
                <div className="detail-item-top">
                  <span className="mono muted">
                    {item.type}
                  </span>

                  <span
                    className={`severity-pill ${item.severity}`}
                  >
                    {item.severity}
                  </span>
                </div>

                <div className="detail-item-text">
                  {item.description}
                </div>
              </div>
            ))}

            {!vulnerabilities.length &&
            !softwareVulnerabilities.length ? (
              <div className="empty-state">
                No vulnerabilities detected.
              </div>
            ) : null}
          </div>
        </section>
      ) : null}

      {/* =========================================================
          SOFTWARE
      ========================================================= */}

      {activeSection === 'software' ? (
        <section className="detail-grid-panels system-software-layout">

          <div className="panel">
            <div className="section-title with-icon">
              <CubeIcon className="tiny-icon" /> Installed
              Software ({software.length})
            </div>

            <div className="software-list">
              {software.map((item) => {
                const vuln =
                  detectSoftwareVulnerability(item);

                return (
                  <div
                    className="software-row"
                    key={`${item.name}-${item.version}`}
                  >
                    <div>
                      <span className="software-name">
                        {item.name}
                      </span>

                      <div className="inline-note mono">
                        {item.package_manager ||
                          'package'}
                      </div>
                    </div>

                    <div className="software-meta software-meta-stack">
                      <span className="mono muted">
                        {item.version}
                      </span>

                      {vuln ? (
                        <span
                          className={`severity-pill ${vuln.severity}`}
                        >
                          Vulnerable
                        </span>
                      ) : item.outdated ? (
                        <span className="severity-pill medium subtle">
                          Outdated
                        </span>
                      ) : (
                        <span className="severity-pill online subtle">
                          Secure
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}

              {!software.length ? (
                <div className="empty-state">
                  No package details available.
                </div>
              ) : null}
            </div>

            <div className="mini-summary">
              <span>High {counts.high}</span>
              <span>Medium {counts.medium}</span>
              <span>Low {counts.low}</span>
            </div>
          </div>

          {/* =========================================================
              OUTDATED SOFTWARE + LTS
          ========================================================= */}

          <div className="panel">
            <div className="section-title">
              Outdated / Review Needed (
              {outdatedSoftware.length})
            </div>

            <div className="detail-card-list">
              {outdatedSoftware.map((item) => {
                const vuln =
                  detectSoftwareVulnerability(item);

                return (
                  <div
                    className="detail-item-card"
                    key={`${item.name}-${item.version}-lts`}
                  >
                    <div className="detail-item-top">
                      <span className="software-name">
                        {item.name}
                      </span>

                      <span
                        className={`severity-pill ${
                          vuln
                            ? vuln.severity
                            : item.outdated
                            ? 'medium'
                            : 'low'
                        }`}
                      >
                        {vuln
                          ? 'Vulnerable'
                          : item.outdated
                          ? 'Outdated'
                          : 'Review'}
                      </span>
                    </div>

                    <div className="detail-item-text">
                      Current Version:{' '}
                      <span className="mono">
                        {item.version}
                      </span>
                    </div>

                    <div className="detail-item-text">
                      Recommended LTS:{' '}
                      <span className="mono">
                        {vuln?.fix || inferLtsSuggestion(item)}
                      </span>
                    </div>

                    {vuln ? (
                      <>
                        <div className="detail-item-text">
                          Vulnerability:{' '}
                          <span className="mono">
                            {vuln.cve}
                          </span>
                        </div>

                        <div className="detail-item-text">
                          {vuln.description}
                        </div>
                      </>
                    ) : null}
                  </div>
                );
              })}

              {!outdatedSoftware.length ? (
                <div className="empty-state">
                  No outdated software detected.
                </div>
              ) : null}
            </div>
          </div>
        </section>
      ) : null}

      {/* =========================================================
          PORTS
      ========================================================= */}

      {activeSection === 'ports' ? (
        <section className="panel">
          <div className="section-title">
            Open Ports ({ports.length})
          </div>

          <div className="detail-card-list">
            {ports.map((item) => (
              <div
                className="detail-item-card"
                key={`${item.port}-${item.protocol}`}
              >
                <div className="detail-item-top">
                  <span className="mono muted">
                    :{item.port} /{' '}
                    {(item.protocol || 'tcp').toUpperCase()}
                  </span>

                  <span
                    className={`severity-pill ${
                      item.risk === 'critical'
                        ? 'high'
                        : item.risk
                    }`}
                  >
                    {item.risk}
                  </span>
                </div>

                <div className="detail-item-text">
                  {item.service || 'Unknown service'}
                </div>
              </div>
            ))}

            {!ports.length ? (
              <div className="empty-state">
                No open port details available.
              </div>
            ) : null}
          </div>
        </section>
      ) : null}
    </div>
  );
}

function Systems() {
  const [liveDetails, setLiveDetails] =
    useState(null);

  const [searchQuery, setSearchQuery] =
    useState('');

  const { hostname: systemKey } = useParams();

  const navigate = useNavigate();
  const location = useLocation();

  const user = getStoredUser();

  const { liveSystems, liveFindings } =
    useLiveAgentData(1000);

  useEffect(() => {
    if (!systemKey) {
      return;
    }

    let active = true;

    const load = async () => {
      try {
        const detail =
          await fetchAgentDetails(systemKey);

        if (active) {
          setLiveDetails(detail);
        }
      } catch {
        if (active) {
          setLiveDetails(null);
        }
      }
    };

    load();

    const timer = window.setInterval(load, 1000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [systemKey]);

  const systems = getVisibleSystems(
    user,
    liveSystems,
  );

  const queryParams = useMemo(
    () => new URLSearchParams(location.search),
    [location.search],
  );

  const highlightParam =
    queryParams.get('highlight');

  const highlightedSystemParam =
    queryParams.get('system');

  const highlightedSystemKeys = useMemo(() => {
    const keys = new Set();

    if (!highlightParam) {
      return keys;
    }

    systems.forEach((system) => {
      const key =
        system.agent_key ||
        system.agent_id ||
        system.hostname;

      if (
        highlightParam === 'system' &&
        highlightedSystemParam === key
      ) {
        keys.add(key);
        return;
      }

      if (highlightParam === 'all') {
        keys.add(key);
        return;
      }

      if (
        highlightParam === 'online' &&
        system.status === 'online'
      ) {
        keys.add(key);
        return;
      }

      const vulnCount =
        getSystemVulnerabilityCount(
          key,
          liveFindings,
        );

      if (
        highlightParam === 'vulnerable' &&
        vulnCount > 0
      ) {
        keys.add(key);
      }
    });

    return keys;
  }, [
    highlightParam,
    highlightedSystemParam,
    systems,
    liveFindings,
  ]);

  const systemsByKey = useMemo(
    () =>
      systems.reduce((acc, system) => {
        acc[
          system.agent_key ||
            system.agent_id ||
            system.hostname
        ] = system;

        return acc;
      }, {}),
    [systems],
  );

  const scrollToTop = () => {
    window.scrollTo({
      top: 0,
      behavior: 'smooth',
    });
  };

  if (systemKey) {
    const base = systemsByKey[systemKey];

    const detailSystem = liveDetails
      ? {
          ...base,
          ...liveDetails,
          packages:
            liveDetails.packages ??
            base.packages,
          findings:
            liveDetails.findings ??
            getSystemVulnerabilities(
              systemKey,
              liveFindings,
            ),
        }
      : {
          ...base,
          findings: getSystemVulnerabilities(
            systemKey,
            liveFindings,
          ),
        };

    return <SystemDetail system={detailSystem} />;
  }

  const filteredSystems = systems.filter(
    (system) => {
      const query = searchQuery.toLowerCase();

      return (
        system.hostname
          .toLowerCase()
          .includes(query) ||
        system.ip_address
          .toLowerCase()
          .includes(query)
      );
    },
  );

  return (
    <div className="page systems-page">
      <header className="page-copy">
        <h1>Systems</h1>
        <p>{systems.length} monitored systems</p>
      </header>

      <section className="panel search-panel">
        <input
          type="text"
          className="search-input"
          placeholder="Search by hostname or IP address..."
          value={searchQuery}
          onChange={(e) =>
            setSearchQuery(e.target.value)
          }
        />
      </section>

      {!systems.length ? (
        <section className="panel">
          <div className="empty-state">
            No live systems have been reported
            by the agent yet.
          </div>
        </section>
      ) : null}

      {systems.length > 0 &&
      !filteredSystems.length ? (
        <section className="panel">
          <div className="empty-state">
            No systems match your search.
          </div>
        </section>
      ) : null}

      <SystemList
        systems={filteredSystems}
        findings={liveFindings}
        selectedSystemKey={systemKey}
        highlightedSystemKeys={
          highlightedSystemKeys
        }
        onSelect={(nextSystemKey) =>
          navigate(`/systems/${nextSystemKey}`)
        }
      />

      <button
        type="button"
        className="back-link up-button"
        onClick={scrollToTop}
      >
        <ArrowUpIcon className="back-icon" />
        <span>Up</span>
      </button>
    </div>
  );
}

export default Systems;