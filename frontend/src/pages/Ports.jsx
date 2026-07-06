import { useEffect, useMemo, useState } from 'react';
import { getStoredUser, getVisibleSystems } from '../data/secopsData';
import { fetchAgentDetails, useLiveAgentData } from '../hooks/useLiveAgentData';

function Ports() {
  const [systemDetails, setSystemDetails] = useState({});
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const user = useMemo(() => getStoredUser(), []);
  const { liveSystems } = useLiveAgentData(1000);
  const visibleSystems = useMemo(() => getVisibleSystems(user, liveSystems), [user, liveSystems]);
  const systemKeysSignature = useMemo(
    () => visibleSystems.map((system) => system.agent_key || system.agent_id || system.hostname).join('|'),
    [visibleSystems],
  );

  useEffect(() => {
    let active = true;
    const loadDetails = async () => {
      if (!visibleSystems.length) {
        setSystemDetails({});
        setLoading(false);
        return;
      }

      const detailsMap = {};

      await Promise.all(
        visibleSystems.map(async (system) => {
          const systemKey = system.agent_key || system.agent_id || system.hostname;
          try {
            const response = await fetchAgentDetails(systemKey);
            if (active) {
              detailsMap[systemKey] = response;
            }
          } catch (err) {
            if (active) {
              detailsMap[systemKey] = { ...system, ports: [] };
            }
          }
        }),
      );

      if (!active) {
        return;
      }
      setSystemDetails(detailsMap);
      setLoading(false);
    };

    setLoading(true);
    loadDetails();
    const timer = window.setInterval(loadDetails, 1000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [systemKeysSignature]);

  const portRows = useMemo(() => {
    return visibleSystems.flatMap((system) => {
      const systemKey = system.agent_key || system.agent_id || system.hostname;
      const details = systemDetails[systemKey] || {};
      const ports = Array.isArray(details.ports) ? details.ports : [];
      return ports.map((port, index) => ({
        key: `${systemKey}-${port.port}-${port.protocol}-${index}`,
        system: system.hostname,
        ip_address: system.ip_address,
        os_name: system.os_name,
        os_version: system.os_version,
        port: port.port || 'unknown',
        protocol: port.protocol || 'tcp',
        service: port.service || 'Unknown',
        risk: port.risk || 'low',
      }));
    });
  }, [visibleSystems, systemDetails]);

  const filteredPorts = useMemo(() => {
    let filtered = portRows;
    
    if (severityFilter !== 'all') {
      filtered = filtered.filter(p => {
        const riskLevel = p.risk === 'critical' ? 'critical' : p.risk;
        return riskLevel === severityFilter;
      });
    }
    
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      filtered = filtered.filter(p => 
        p.system.toLowerCase().includes(query) ||
        p.ip_address.toLowerCase().includes(query) ||
        p.port.toString().includes(query) ||
        p.service.toLowerCase().includes(query)
      );
    }
    
    return filtered;
  }, [portRows, severityFilter, searchQuery]);

  const riskCounts = useMemo(() => ({
    all: portRows.length,
    critical: portRows.filter(p => p.risk === 'critical').length,
    high: portRows.filter(p => p.risk === 'high').length,
    medium: portRows.filter(p => p.risk === 'medium').length,
    low: portRows.filter(p => p.risk === 'low').length,
  }), [portRows]);

  return (
    <div className="page ports-page">
      <header className="page-copy">
        <h1>Open Ports</h1>
        <p>{portRows.length} open port entries across {visibleSystems.length} monitored systems</p>
      </header>

      <div className="filter-row">
        <button
          key="all"
          type="button"
          className={`filter-chip ${severityFilter === 'all' ? 'active' : ''}`}
          onClick={() => setSeverityFilter('all')}
        >
          All ({riskCounts.all})
        </button>
        <button
          key="critical"
          type="button"
          className={`filter-chip ${severityFilter === 'critical' ? 'active' : ''}`}
          onClick={() => setSeverityFilter('critical')}
        >
          Critical ({riskCounts.critical})
        </button>
        <button
          key="high"
          type="button"
          className={`filter-chip ${severityFilter === 'high' ? 'active' : ''}`}
          onClick={() => setSeverityFilter('high')}
        >
          High ({riskCounts.high})
        </button>
        <button
          key="medium"
          type="button"
          className={`filter-chip ${severityFilter === 'medium' ? 'active' : ''}`}
          onClick={() => setSeverityFilter('medium')}
        >
          Medium ({riskCounts.medium})
        </button>
        <button
          key="low"
          type="button"
          className={`filter-chip ${severityFilter === 'low' ? 'active' : ''}`}
          onClick={() => setSeverityFilter('low')}
        >
          Low ({riskCounts.low})
        </button>
      </div>

      <section className="panel search-panel">
        <input
          type="text"
          className="search-input"
          placeholder="Search by hostname, IP, port number, or service..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
      </section>

      <section className="panel table-panel">
        <div className="table-scroll">
          <table className="vuln-table">
            <thead>
              <tr>
                <th>System</th>
                <th>IP Address</th>
                <th>OS</th>
                <th>Port</th>
                <th>Protocol</th>
                <th>Service</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan="7" className="muted">Loading open port data…</td>
                </tr>
              ) : !portRows.length ? (
                <tr>
                  <td colSpan="7" className="muted">No open port details available yet.</td>
                </tr>
              ) : !filteredPorts.length ? (
                <tr>
                  <td colSpan="7" className="muted">No ports match your filters.</td>
                </tr>
              ) : (
                filteredPorts.map((item) => (
                  <tr key={item.key}>
                    <td className="mono strong">{item.system}</td>
                    <td className="muted">{item.ip_address}</td>
                    <td className="muted">{item.os_name} {item.os_version}</td>
                    <td>{item.port}</td>
                    <td className="muted">{item.protocol}</td>
                    <td>{item.service}</td>
                    <td><span className={`severity-pill ${item.risk === 'critical' ? 'high' : item.risk}`}>{item.risk}</span></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

export default Ports;
