import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { PulseIcon, ServerIcon, ShieldLogoIcon, AlertIcon, ClockIcon, GlobeIcon, CubeIcon } from '../components/Icons';
import { getStoredUser, getVisibleSystems, getVisibleVulnerabilities, severityCounts } from '../data/secopsData';
import { fetchAgentDetails, useLiveAgentData } from '../hooks/useLiveAgentData';

function StatCard({ label, value, detail, tone, icon, onClick }) {
  const Icon = icon;
  return (
    <button type="button" className={`metric-card ${tone} ${onClick ? 'clickable' : ''}`} onClick={onClick}>
      <div className="metric-card-head">
        <span>{label}</span>
        <Icon className="metric-card-icon" />
      </div>
      <div className="metric-card-value-row">
        <span className="metric-card-value">{value}</span>
        {detail ? <span className="metric-card-detail">{detail}</span> : null}
      </div>
    </button>
  );
}

function formatTickValue(value) {
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(value % 1_000_000 === 0 ? 0 : 1)}m`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(value % 1_000 === 0 ? 0 : 1)}k`;
  }
  return String(value);
}

function niceStep(rawStep) {
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const residual = rawStep / magnitude;
  if (residual <= 1.5) return 1 * magnitude;
  if (residual <= 3) return 2 * magnitude;
  if (residual <= 7) return 5 * magnitude;
  return 10 * magnitude;
}

function BarChart({ systems, onSelectSystem }) {
  const maxValue = Math.max(...systems.map((item) => item.count), 1);
  const tickCount = 7;
  const rawStep = maxValue / (tickCount - 1);
  const step = niceStep(rawStep);
  const chartMax = Math.max(step * Math.ceil(maxValue / step), step);
  const ticks = Array.from({ length: tickCount }, (_, idx) => idx * step).reverse();

  return (
    <div className="chart-card chart-wide">
      <div className="section-title">Vulnerabilities by System</div>
      {!systems.length ? <div className="empty-state">No live findings received from the agent yet.</div> : null}
      <div className="bar-chart">
        <div className="bar-chart-scale">
          {ticks.map((tick) => (
            <span key={tick}>{formatTickValue(tick)}</span>
          ))}
        </div>
        <div className="bar-chart-bars">
          {systems.map((system) => (
            <button
              type="button"
              className="bar-group"
              key={system.agent_key || system.hostname}
              onClick={() => onSelectSystem?.(system)}
              style={{ background: 'none', border: 'none', padding: 0 }}
            >
              <span className="bar-value">{system.count}</span>
              <div className="bar-column">
                <div
                  className={`bar-fill ${system.color}`}
                  style={{ height: `${(system.count / chartMax) * 100}%` }}
                />
              </div>
              <div className="bar-label">{system.hostname}</div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function DonutChart({ counts, onSelectSeverity }) {
  const entries = [
    { key: 'high', label: `High (${counts.high})`, value: counts.high, color: '#ef2f2f' },
    { key: 'medium', label: `Medium (${counts.medium})`, value: counts.medium, color: '#f7a40a' },
    { key: 'low', label: `Low (${counts.low})`, value: counts.low, color: '#94a3b8' },
  ];
  const total = entries.reduce((sum, item) => sum + item.value, 0) || 1;
  let offset = 0;

  return (
    <div className="chart-card chart-narrow">
      <div className="section-title">Severity Distribution</div>
      <div className="donut-wrap">
        <div className="donut-chart-wrapper">
          <svg className="donut-chart" viewBox="0 0 120 120" aria-hidden="true">
            {entries.map((entry) => {
              const circumference = 2 * Math.PI * 34;
              const dash = (entry.value / total) * circumference;
              const segment = (
                <circle
                  key={entry.label}
                  cx="60"
                  cy="60"
                  r="34"
                  fill="none"
                  stroke={entry.color}
                  strokeWidth="18"
                  strokeDasharray={`${dash} ${circumference - dash}`}
                  strokeDashoffset={-offset}
                  transform="rotate(-135 60 60)"
                  style={{ cursor: entry.value ? 'pointer' : 'default' }}
                  onClick={entry.value ? () => onSelectSeverity?.(entry.key) : undefined}
                />
              );
              offset += dash;
              return segment;
            })}
            <circle cx="60" cy="60" r="22" fill="var(--chart-hole)" />
          </svg>
        </div>

        <div className="severity-legend">
          {entries.map((entry) => (
            <button
              type="button"
              className="legend-item"
              key={entry.label}
              onClick={() => entry.value && onSelectSeverity?.(entry.key)}
              style={{ background: 'none', border: 'none', padding: 0 }}
            >
              <span className="legend-dot" style={{ backgroundColor: entry.color }} />
              <span>{entry.label}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function findingQuery(item) {
  const params = new URLSearchParams();
  params.set('highlight', item.severity);
  params.set('agent', item.agent_key || item.agent_id || item.hostname);
  params.set('type', item.type);
  if (item.detectedAt) {
    params.set('detected', item.detectedAt);
  }
  return params.toString();
}

function toUtcDate(value) {
  if (!value) {
    return null;
  }

  const normalized = /[zZ]|[+-]\d{2}:\d{2}$/.test(value) ? value : `${value}Z`;
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function formatTimestamp(value) {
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
    : 'Waiting for agent refresh';
}

function formatUptime(seconds) {
  const total = Math.max(0, Math.floor(seconds ?? 0));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  return `${days}d ${hours}h ${minutes}m`;
}

function SystemOverviewPanel({ system }) {
  if (!system) {
    return (
      <section className="panel hero-panel">
        <div className="section-title">Latest Agent Snapshot</div>
        <div className="empty-state">No live system report has reached the dashboard yet.</div>
      </section>
    );
  }

  return (
    <section className="panel hero-panel">
      <div className="system-hero-top">
        <div>
          <div className="system-hero-title">
            <span className="mono system-name">{system.hostname}</span>
            <span className={`system-state ${system.status}`}>
              {system.status === 'online' ? 'Online' : system.status === 'degraded' ? 'Degraded' : 'Offline'}
            </span>
          </div>
          <div className="system-hero-meta">
            <span><GlobeIcon className="tiny-icon" /> {system.ip_address}</span>
            <span>{system.os_name} {system.os_version}</span>
            <span><ClockIcon className="tiny-icon" /> Updated: {formatTimestamp(system.last_seen)}</span>
          </div>
        </div>
      </div>

      <div className="resource-grid">
        <div className="resource-track">
          <div className="resource-label">CPU <span>{Math.round(system.cpu_percent ?? 0)}%</span></div>
          <div className="progress-bar"><div className="progress-fill" style={{ width: `${Math.round(system.cpu_percent ?? 0)}%` }} /></div>
        </div>
        <div className="resource-track">
          <div className="resource-label">RAM <span>{Math.round(system.memory_percent ?? 0)}%</span></div>
          <div className="progress-bar"><div className="progress-fill" style={{ width: `${Math.round(system.memory_percent ?? 0)}%` }} /></div>
        </div>
      </div>

      <div className="resource-grid dashboard-secondary-grid">
        <div className="resource-track">
          <div className="resource-label">Disk <span>{Math.round(system.disk_percent ?? 0)}%</span></div>
          <div className="progress-bar"><div className="progress-fill" style={{ width: `${Math.round(system.disk_percent ?? 0)}%` }} /></div>
        </div>
        <div className="resource-track">
          <div className="resource-label">Uptime <span>{formatUptime(system.uptime)}</span></div>
        </div>
      </div>
    </section>
  );
}

function Dashboard() {
  const [primarySystemDetails, setPrimarySystemDetails] = useState(null);
  const user = getStoredUser();
  const { liveSystems, liveFindings } = useLiveAgentData(1000);

  useEffect(() => {
    let active = true;
    const load = async () => {
      const primarySystemKey = liveSystems[0]?.agent_key || liveSystems[0]?.agent_id || liveSystems[0]?.hostname;
      if (!primarySystemKey) {
        if (active) {
          setPrimarySystemDetails(null);
        }
        return;
      }

      try {
        const detail = await fetchAgentDetails(primarySystemKey);
        if (active) {
          setPrimarySystemDetails(detail);
        }
      } catch {
        if (active) {
          setPrimarySystemDetails(null);
        }
      }
    };

    load();
    return () => {
      active = false;
    };
  }, [liveSystems]);

  const visibleSystems = getVisibleSystems(user, liveSystems);
  const visibleFindings = getVisibleVulnerabilities(user.role, liveFindings, liveSystems);
  const navigate = useNavigate();
  const stats = useMemo(
    () => ({
      totalSystems: visibleSystems.length,
      onlineSystems: visibleSystems.filter((system) => system.status === 'online').length,
      vulnerableSystems: visibleSystems.filter((system) => visibleFindings.some((item) => (item.agent_key || item.agent_id || item.hostname) === (system.agent_key || system.hostname))).length,
      criticalIssues: visibleFindings.filter((item) => item.severity === 'high').length,
    }),
    [visibleFindings, visibleSystems],
  );
  const counts = severityCounts(visibleFindings);
  const onlinePct = Math.round((stats.onlineSystems / Math.max(stats.totalSystems, 1)) * 100);
  const primarySystem = primarySystemDetails
    ? { ...visibleSystems.find((item) => (item.agent_key || item.hostname) === (primarySystemDetails.agent_key || primarySystemDetails.agent_id || primarySystemDetails.hostname)), ...primarySystemDetails }
    : visibleSystems[0] ?? null;
  const chartSystems = useMemo(
    () =>
      visibleSystems
        .filter((system) => visibleFindings.some((item) => (item.agent_key || item.agent_id || item.hostname) === (system.agent_key || system.hostname)))
        .map((system) => ({
          hostname: system.hostname,
          agent_key: system.agent_key,
          count: visibleFindings.filter((item) => (item.agent_key || item.agent_id || item.hostname) === (system.agent_key || system.hostname)).length,
          color: system.dot === 'critical' ? 'danger' : system.dot === 'warning' ? 'warning' : 'info',
        })),
    [visibleFindings, visibleSystems],
  );

  const recentVulnerabilities = visibleFindings.slice(0, 6);
  const subtitle = primarySystem
    ? `Live agent data for ${primarySystem.hostname}`
    : 'Waiting for the local agent to push its first live report';

  return (
    <div className="page dashboard-page">
      <header className="page-copy">
        <h1>Dashboard</h1>
        <p>{subtitle}</p>
      </header>

      <section className="metrics-grid">
        <StatCard
          label="Total Systems"
          value={stats.totalSystems}
          tone="cyan"
          icon={ServerIcon}
          onClick={() => navigate('/systems?highlight=all')}
        />
        <StatCard
          label="Online"
          value={stats.onlineSystems}
          detail={`${onlinePct}%`}
          tone="green"
          icon={PulseIcon}
          onClick={() => navigate('/systems?highlight=online')}
        />
        <StatCard
          label="Vulnerable"
          value={stats.vulnerableSystems}
          tone="amber"
          icon={ShieldLogoIcon}
          onClick={() => navigate('/systems?highlight=vulnerable')}
        />
        <StatCard
          label="Critical Issues"
          value={stats.criticalIssues}
          tone="red"
          icon={AlertIcon}
          onClick={() => navigate('/vulnerabilities?highlight=high')}
        />
      </section>

      <section className="chart-grid">
        <BarChart
          systems={chartSystems}
          onSelectSystem={(system) => navigate(`/systems?highlight=system&system=${encodeURIComponent(system.agent_key)}`)}
        />
        <DonutChart
          counts={counts}
          onSelectSeverity={(severity) => navigate(`/vulnerabilities?highlight=${encodeURIComponent(severity)}`)}
        />
      </section>

      <section className="panel">
        <div className="panel-header">
          <div className="section-title">Recent Vulnerabilities</div>
          <CubeIcon className="panel-corner-icon" />
        </div>
        <div className="finding-list">
          {!recentVulnerabilities.length ? <div className="empty-state">No live vulnerabilities to display yet.</div> : null}
          {recentVulnerabilities.map((item) => (
            <button
              type="button"
              className="finding-row"
              key={`${item.hostname}-${item.type}-${item.detectedAt}`}
              onClick={() => navigate(`/vulnerabilities?${findingQuery(item)}`)}
              style={{ width: '100%', textAlign: 'left', background: 'none', border: 'none' }}
            >
              <span className={`severity-pill ${item.severity}`}>{item.severity === 'high' ? 'High' : item.severity === 'medium' ? 'Medium' : 'Low'}</span>
              <span className="finding-desc">{item.description}</span>
              <span className="finding-host">{item.hostname}</span>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

export default Dashboard;
