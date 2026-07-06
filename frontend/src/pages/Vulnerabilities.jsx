import { useEffect, useMemo, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { getStoredUser, getVisibleSystems, getVisibleVulnerabilities } from '../data/secopsData';
import { useLiveAgentData } from '../hooks/useLiveAgentData';

const filters = [
  { key: 'all', label: 'All' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
];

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
    : 'Unknown';
}

function Vulnerabilities() {
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightSeverity, setHighlightSeverity] = useState('all');
  const [highlightedFinding, setHighlightedFinding] = useState(null);

  // AI MODAL STATES
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiRecommendation, setAiRecommendation] = useState('');

  const location = useLocation();
  const user = getStoredUser();
  const { liveSystems, liveFindings } = useLiveAgentData(1000);

  useEffect(() => {
    const queryParams = new URLSearchParams(location.search);

    const highlight = queryParams.get('highlight');

    setHighlightSeverity(
      highlight === 'high' || highlight === 'medium' || highlight === 'low'
        ? highlight
        : 'all'
    );

    setHighlightedFinding({
      agent: queryParams.get('agent'),
      type: queryParams.get('type'),
      detected: queryParams.get('detected'),
    });
  }, [location.search]);

  const visibleSystems = getVisibleSystems(user, liveSystems);

  const visibleVulnerabilities = getVisibleVulnerabilities(
    user.role,
    liveFindings,
    liveSystems
  );

  const allFindings = visibleVulnerabilities;

  const systemsByKey = useMemo(() => {
    const map = {};

    visibleSystems.forEach((system) => {
      const key = system.agent_key || system.agent_id || system.hostname;
      map[key] = system;
    });

    return map;
  }, [visibleSystems]);

  const enrichedFindings = useMemo(() => {
    return allFindings.map((finding) => {
      const systemKey =
        finding.agent_key || finding.agent_id || finding.hostname;

      const system = systemsByKey[systemKey];

      return {
        ...finding,
        ip_address: system?.ip_address || 'Unknown',
        os_name: system?.os_name || 'Unknown',
        os_version: system?.os_version || '',
      };
    });
  }, [allFindings, systemsByKey]);

  const counts = useMemo(
    () => ({
      all: enrichedFindings.length,
      high: enrichedFindings.filter((item) => item.severity === 'high').length,
      medium: enrichedFindings.filter((item) => item.severity === 'medium').length,
      low: enrichedFindings.filter((item) => item.severity === 'low').length,
    }),
    [enrichedFindings]
  );

  const filtered = useMemo(() => {
    let results =
      severityFilter === 'all'
        ? enrichedFindings
        : enrichedFindings.filter(
            (item) => item.severity === severityFilter
          );

    if (searchQuery) {
      const query = searchQuery.toLowerCase();

      results = results.filter(
        (item) =>
          item.hostname.toLowerCase().includes(query) ||
          item.ip_address.toLowerCase().includes(query) ||
          item.description.toLowerCase().includes(query) ||
          item.type.toLowerCase().includes(query)
      );
    }

    return results;
  }, [enrichedFindings, severityFilter, searchQuery]);

  const isExactHighlightedFinding = (item) => {
    if (!highlightedFinding?.agent || !highlightedFinding?.type) {
      return false;
    }

    return (
      (item.agent_key || item.agent_id || item.hostname) ===
        highlightedFinding.agent &&
      item.type === highlightedFinding.type &&
      (highlightedFinding.detected
        ? (item.detectedAt || '') === highlightedFinding.detected
        : true)
    );
  };

  // AI REQUEST
  const handleAskAI = async (item) => {
    setSelectedFinding(item);
    setIsModalOpen(true);
    setAiLoading(true);
    setAiRecommendation('');

    try {
      const response = await fetch(
        'http://localhost:8000/api/ai/recommendation',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            hostname: item.hostname,
            issue_type: item.type,
            severity: item.severity,
            description: item.description,
          }),
        }
      );

      const data = await response.json();

      setAiRecommendation(
        data?.recommendation ||
          data?.response ||
          'No recommendation generated.'
      );
    } catch (error) {
      setAiRecommendation('Failed to fetch AI recommendation.');
    }

    setAiLoading(false);
  };

  return (
    <div className="page vulnerabilities-page">
      <header className="page-copy">
        <h1>Vulnerabilities</h1>

        <p>
          {enrichedFindings.length} total findings across{' '}
          {visibleSystems.length} monitored systems
        </p>
      </header>

      <div className="filter-row">
        {filters.map((filter) => (
          <button
            key={filter.key}
            type="button"
            className={`filter-chip ${
              severityFilter === filter.key ? 'active' : ''
            }`}
            onClick={() => setSeverityFilter(filter.key)}
          >
            {filter.label} ({counts[filter.key]})
          </button>
        ))}
      </div>

      <section className="panel search-panel">
        <input
          type="text"
          className="search-input"
          placeholder="Search by hostname, IP, type, or description..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
      </section>

      <section className="panel table-panel">
        <div className="table-scroll">
          <table className="vuln-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>System</th>
                <th>IP Address</th>
                <th>OS</th>
                <th>Type</th>
                <th>Description</th>
                <th>Detected</th>
                <th>AI</th>
              </tr>
            </thead>

            <tbody>
              {!filtered.length ? (
                <tr>
                  <td colSpan="8" className="muted">
                    No live findings have been reported yet.
                  </td>
                </tr>
              ) : null}

              {filtered.map((item) => (
                <tr
                  key={`${item.agent_key || item.agent_id || item.hostname}-${item.type}-${item.detectedAt ?? item.description}`}
                  className={
                    isExactHighlightedFinding(item) ||
                    (highlightSeverity !== 'all' &&
                      item.severity === highlightSeverity)
                      ? 'highlighted-row'
                      : ''
                  }
                >
                  <td>
                    <span className={`severity-pill ${item.severity}`}>
                      {item.severity === 'high'
                        ? 'High'
                        : item.severity === 'medium'
                        ? 'Medium'
                        : 'Low'}
                    </span>
                  </td>

                  <td className="mono strong">{item.hostname}</td>

                  <td className="muted">{item.ip_address}</td>

                  <td className="muted">
                    {item.os_name} {item.os_version}
                  </td>

                  <td className="muted">{item.type}</td>

                  <td>{item.description}</td>

                  <td className="muted">
                    {formatTimestamp(item.detectedAt)}
                  </td>

                  <td>
                    <button
                      onClick={() => handleAskAI(item)}
                      className="filter-chip active"
                    >
                      Ask AI
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* AI MODAL */}
      {isModalOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.7)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            padding: '20px',
          }}
        >
          <div
            style={{
              background: '#111827',
              borderRadius: '16px',
              width: '100%',
              maxWidth: '800px',
              maxHeight: '85vh',
              overflowY: 'auto',
              padding: '24px',
              color: '#f3f4f6',
              border: '1px solid #374151',
              boxShadow: '0 20px 40px rgba(0,0,0,0.5)',
            }}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: '20px',
              }}
            >
              <div>
                <h2 style={{ margin: 0 }}>AI Security Recommendation</h2>

                {selectedFinding && (
                  <p style={{ marginTop: '8px', color: '#9ca3af' }}>
                    {selectedFinding.hostname} • {selectedFinding.type}
                  </p>
                )}
              </div>

              <button
                onClick={() => setIsModalOpen(false)}
                style={{
                  background: '#ef4444',
                  border: 'none',
                  color: 'white',
                  padding: '10px 14px',
                  borderRadius: '8px',
                  cursor: 'pointer',
                  fontWeight: 'bold',
                }}
              >
                Close
              </button>
            </div>

            {aiLoading ? (
              <div
                style={{
                  textAlign: 'center',
                  padding: '40px',
                  color: '#9ca3af',
                }}
              >
                Generating AI recommendation...
              </div>
            ) : (
              <div
                style={{
                  whiteSpace: 'pre-wrap',
                  lineHeight: 1.7,
                  background: '#1f2937',
                  padding: '20px',
                  borderRadius: '12px',
                  border: '1px solid #374151',
                }}
              >
                {typeof aiRecommendation === 'string'
                  ? aiRecommendation
                  : JSON.stringify(aiRecommendation, null, 2)}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default Vulnerabilities;