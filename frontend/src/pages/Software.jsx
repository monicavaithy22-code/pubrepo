import { useEffect, useMemo, useState } from 'react';
import { getStoredUser, getVisibleSystems } from '../data/secopsData';
import { fetchAgentDetails, useLiveAgentData } from '../hooks/useLiveAgentData';

function Software() {
  const [systemDetails, setSystemDetails] = useState({});
  const [loading, setLoading] = useState(true);
  const [filterType, setFilterType] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  const user = useMemo(() => getStoredUser(), []);
  const { liveSystems } = useLiveAgentData(1000);

  const visibleSystems = useMemo(
    () => getVisibleSystems(user, liveSystems),
    [user, liveSystems],
  );

  const systemKeysSignature = useMemo(
    () =>
      visibleSystems
        .map((system) => system.agent_key || system.agent_id || system.hostname)
        .join('|'),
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
          const systemKey =
            system.agent_key || system.agent_id || system.hostname;

          try {
            const response = await fetchAgentDetails(systemKey);

            if (active) {
              detailsMap[systemKey] = response;
            }
          } catch {
            if (active) {
              detailsMap[systemKey] = {
                ...system,
                packages: [],
              };
            }
          }
        }),
      );

      if (!active) return;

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

  const packageRows = useMemo(() => {
    return visibleSystems.flatMap((system) => {
      const systemKey =
        system.agent_key || system.agent_id || system.hostname;

      const details = systemDetails[systemKey] || {};

      const packages = Array.isArray(details.packages)
        ? details.packages
        : [];

      return packages.map((pkg, index) => {
        const vulnerabilities = Array.isArray(pkg.vulnerabilities)
          ? pkg.vulnerabilities
          : [];

        const highestSeverity =
          vulnerabilities.find((v) => v.severity === 'critical')
            ? 'critical'
            : vulnerabilities.find((v) => v.severity === 'high')
            ? 'high'
            : vulnerabilities.find((v) => v.severity === 'medium')
            ? 'medium'
            : vulnerabilities.find((v) => v.severity === 'low')
            ? 'low'
            : null;

        return {
          key: `${systemKey}-${pkg.name}-${pkg.version}-${index}`,

          system: system.hostname,
          ip_address: system.ip_address,
          os_name: system.os_name,
          os_version: system.os_version,

          packageName: pkg.name || 'Unknown',
          version: pkg.version || 'Unknown',

          latest:
            pkg.lts_version ||
            pkg.latest_version ||
            'Current',

          status:
            vulnerabilities.length > 0
              ? 'Vulnerable'
              : pkg.outdated
              ? 'Outdated'
              : 'Up to date',

          outdated: !!pkg.outdated,

          vulnerabilities,
          vulnerabilityCount: vulnerabilities.length,
          severity: highestSeverity,
        };
      });
    });
  }, [visibleSystems, systemDetails]);

  const filteredPackages = useMemo(() => {
    let filtered = packageRows;

    if (filterType === 'outdated') {
      filtered = filtered.filter(
        (pkg) =>
          pkg.outdated ||
          pkg.vulnerabilityCount > 0,
      );
    }

    if (searchQuery) {
      const query = searchQuery.toLowerCase();

      filtered = filtered.filter(
        (pkg) =>
          pkg.system.toLowerCase().includes(query) ||
          pkg.ip_address.toLowerCase().includes(query) ||
          pkg.packageName.toLowerCase().includes(query) ||
          pkg.version.toLowerCase().includes(query),
      );
    }

    return filtered;
  }, [packageRows, filterType, searchQuery]);

  return (
    <div className="page software-page">
      <header className="page-copy">
        <h1>Installed Software</h1>

        <p>
          {packageRows.length} package entries across{' '}
          {visibleSystems.length} monitored systems
        </p>
      </header>

      <div className="filter-row">
        <button
          type="button"
          className={`filter-chip ${
            filterType === 'all' ? 'active' : ''
          }`}
          onClick={() => setFilterType('all')}
        >
          All ({packageRows.length})
        </button>

        <button
          type="button"
          className={`filter-chip ${
            filterType === 'outdated' ? 'active' : ''
          }`}
          onClick={() => setFilterType('outdated')}
        >
          Vulnerable / Outdated (
          {
            packageRows.filter(
              (p) =>
                p.outdated ||
                p.vulnerabilityCount > 0,
            ).length
          }
          )
        </button>
      </div>

      <section className="panel search-panel">
        <input
          type="text"
          className="search-input"
          placeholder="Search by hostname, IP, package name, or version..."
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
                <th>Package</th>
                <th>Version</th>
                <th>Latest/LTS</th>
                <th>Vulnerabilities</th>
                <th>Severity</th>
                <th>Status</th>
              </tr>
            </thead>

            <tbody>
              {loading ? (
                <tr>
                  <td colSpan="9" className="muted">
                    Loading installed software data…
                  </td>
                </tr>
              ) : !packageRows.length ? (
                <tr>
                  <td colSpan="9" className="muted">
                    No installed software details available yet.
                  </td>
                </tr>
              ) : !filteredPackages.length ? (
                <tr>
                  <td colSpan="9" className="muted">
                    No packages match your filters.
                  </td>
                </tr>
              ) : (
                filteredPackages.map((item) => (
                  <tr key={item.key}>
                    <td className="mono strong">
                      {item.system}
                    </td>

                    <td className="muted">
                      {item.ip_address}
                    </td>

                    <td className="muted">
                      {item.os_name} {item.os_version}
                    </td>

                    <td>{item.packageName}</td>

                    <td className="muted">
                      {item.version}
                    </td>

                    <td className="muted">
                      {item.latest}
                    </td>

                    <td>
                      {item.vulnerabilityCount > 0 ? (
                        <span className="severity-pill high">
                          {item.vulnerabilityCount} CVE
                        </span>
                      ) : (
                        <span className="muted">0</span>
                      )}
                    </td>

                    <td>
                      {item.severity ? (
                        <span
                          className={`severity-pill ${item.severity}`}
                        >
                          {item.severity}
                        </span>
                      ) : (
                        <span className="muted">-</span>
                      )}
                    </td>

                    <td>
                      <span
                        className={`severity-pill ${
                          item.status === 'Vulnerable'
                            ? 'high'
                            : item.status === 'Outdated'
                            ? 'medium'
                            : 'online'
                        }`}
                      >
                        {item.status}
                      </span>
                    </td>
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

export default Software;