import { useEffect, useMemo, useState } from 'react';
import axios from 'axios';
import { jsPDF } from 'jspdf';
import { getStoredUser, getVisibleSystems, getVisibleVulnerabilities } from '../data/secopsData';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';
const OVERALL_KEY = '__overall__';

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

function Reports() {
  const [liveSystems, setLiveSystems] = useState([]);
  const [liveFindings, setLiveFindings] = useState([]);
  const [systemDetails, setSystemDetails] = useState(null);
  const [selectedSystem, setSelectedSystem] = useState(OVERALL_KEY);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const user = getStoredUser();

  useEffect(() => {
    let active = true;
    const loadAll = async () => {
      try {
        const [agentsResponse, findingsResponse] = await Promise.all([
          axios.get(`${API_URL}/api/agents`),
          axios.get(`${API_URL}/api/findings`),
        ]);

        if (!active) {
          return;
        }

        setLiveSystems(Array.isArray(agentsResponse.data) ? agentsResponse.data : []);
        setLiveFindings(Array.isArray(findingsResponse.data) ? findingsResponse.data : []);
      } catch (error) {
        if (active) {
          setLiveSystems([]);
          setLiveFindings([]);
        }
      }
    };

    loadAll();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (selectedSystem === OVERALL_KEY) {
      setSystemDetails(null);
      return;
    }

    let active = true;
    const loadDetails = async () => {
      setLoadingDetails(true);
      try {
        const response = await axios.get(`${API_URL}/api/agents/${encodeURIComponent(selectedSystem)}`);
        if (active) {
          setSystemDetails(response.data);
        }
      } catch (error) {
        if (active) {
          setSystemDetails(null);
        }
      } finally {
        if (active) {
          setLoadingDetails(false);
        }
      }
    };

    loadDetails();
    return () => {
      active = false;
    };
  }, [selectedSystem]);

  const visibleSystems = getVisibleSystems(user, liveSystems);
  const visibleVulnerabilities = getVisibleVulnerabilities(user.role, liveFindings, liveSystems);
  const systemOptions = useMemo(
    () => [{ key: OVERALL_KEY, label: 'Overall System Summary' }, ...visibleSystems.map((system) => ({ key: system.agent_key || system.agent_id || system.hostname, label: system.hostname }))],
    [visibleSystems],
  );

  const stats = useMemo(() => {
    const onlineSystems = visibleSystems.filter((item) => item.status === 'online').length;
    const vulnerableSystems = visibleSystems.filter((item) =>
      visibleVulnerabilities.some((vuln) => (vuln.agent_key || vuln.agent_id || vuln.hostname) === (item.agent_key || item.hostname)),
    ).length;

    return {
      totalSystems: visibleSystems.length,
      onlineSystems,
      offlineSystems: visibleSystems.length - onlineSystems,
      vulnerableSystems,
      totalFindings: visibleVulnerabilities.length,
    };
  }, [visibleSystems, visibleVulnerabilities]);

  const generateReport = () => {
    const doc = new jsPDF();
    let y = 20;

    const selectedSystemKey = selectedSystem;
    const selectedSystemEntry = visibleSystems.find((system) => (system.agent_key || system.agent_id || system.hostname) === selectedSystemKey);
    const selectedSystemVulnerabilities = visibleVulnerabilities.filter(
      (item) => (item.agent_key || item.agent_id || item.hostname) === selectedSystemKey,
    );
    const severityCounts = selectedSystem === OVERALL_KEY
      ? {
          critical: visibleVulnerabilities.filter((v) => v.severity === 'critical').length,
          high: visibleVulnerabilities.filter((v) => v.severity === 'high').length,
          medium: visibleVulnerabilities.filter((v) => v.severity === 'medium').length,
          low: visibleVulnerabilities.filter((v) => v.severity === 'low').length,
        }
      : {
          critical: selectedSystemVulnerabilities.filter((v) => v.severity === 'critical').length,
          high: selectedSystemVulnerabilities.filter((v) => v.severity === 'high').length,
          medium: selectedSystemVulnerabilities.filter((v) => v.severity === 'medium').length,
          low: selectedSystemVulnerabilities.filter((v) => v.severity === 'low').length,
        };

    doc.setFontSize(18);
    doc.text('SECOPS PDF Report', 14, y);
    y += 10;

    doc.setFontSize(12);
    doc.text(
      `Report type: ${selectedSystem === OVERALL_KEY ? 'Overall System Summary' : `System: ${systemDetails?.hostname ?? selectedSystemEntry?.hostname ?? selectedSystem}`}`,
      14,
      y,
    );
    y += 8;
    doc.text(`Generated: ${new Date().toLocaleString()}`, 14, y);
    y += 14;

    if (selectedSystem === OVERALL_KEY) {
      doc.setFontSize(14);
      doc.text('Overall System Summary', 14, y);
      y += 10;

      const overallLines = [
        `Total systems monitored: ${stats.totalSystems}`,
        `Online systems: ${stats.onlineSystems}`,
        `Offline systems: ${stats.offlineSystems}`,
        `Vulnerable systems: ${stats.vulnerableSystems}`,
        `Total vulnerability findings: ${stats.totalFindings}`,
        `Severity breakdown: Critical ${severityCounts.critical}, High ${severityCounts.high}, Medium ${severityCounts.medium}, Low ${severityCounts.low}`,
      ];
      overallLines.forEach((line) => {
        doc.text(line, 14, y);
        y += 8;
      });
      y += 10;

      doc.setFontSize(14);
      doc.text('System Inventory', 14, y);
      y += 10;

      visibleSystems.forEach((system) => {
        if (y > 260) {
          doc.addPage();
          y = 20;
        }

        const systemVulns = visibleVulnerabilities.filter(
          (item) => (item.agent_key || item.agent_id || item.hostname) === (system.agent_key || system.agent_id || system.hostname),
        );
        const systemPorts = Array.isArray(system.ports) ? system.ports.length : 0;
        const systemPackages = Array.isArray(system.packages) ? system.packages.length : 0;

        doc.setFontSize(12);
        doc.text(
          `• ${system.hostname} (${system.ip_address}) — ${system.os_name} ${system.os_version} — ${system.status}`,
          14,
          y,
        );
        y += 8;
        doc.text(
          `   Packages: ${systemPackages}, Ports: ${systemPorts}, Findings: ${systemVulns.length}`,
          14,
          y,
        );
        y += 10;
      });

      if (visibleVulnerabilities.length) {
        doc.setFontSize(14);
        doc.text('Top Vulnerability Findings', 14, y);
        y += 10;

        visibleVulnerabilities.slice(0, 10).forEach((finding) => {
          if (y > 260) {
            doc.addPage();
            y = 20;
          }
          doc.setFontSize(12);
          doc.text(
            `• [${finding.severity?.toUpperCase() || 'N/A'}] ${finding.type || finding.description || 'Unknown'} (${finding.agent_key || finding.agent_id || finding.hostname})`,
            14,
            y,
          );
          y += 8;
          if (finding.description) {
            doc.text(`   ${finding.description}`, 16, y);
            y += 8;
          }
        });
      }
    } else {
      doc.setFontSize(14);
      doc.text('System Summary', 14, y);
      y += 10;

      const details = systemDetails || selectedSystemEntry;
      const detailLines = [
        `Hostname: ${details?.hostname ?? 'Unknown'}`,
        `IP address: ${details?.ip_address ?? 'Unknown'}`,
        `Status: ${details?.status ?? 'Unknown'}`,
        `OS: ${details?.os_name ?? 'Unknown'} ${details?.os_version ?? ''}`.trim(),
        `Last seen: ${formatTimestamp(details?.timestamp)}`,
        `CPU usage: ${Math.round(details?.cpu_percent ?? 0)}%`,
        `Memory usage: ${Math.round(details?.memory_percent ?? 0)}%`,
        `Disk usage: ${Math.round(details?.disk_percent ?? 0)}%`,
        `Package count: ${Array.isArray(details?.packages) ? details.packages.length : 'Unknown'}`,
        `Open ports: ${Array.isArray(details?.ports) ? details.ports.length : 'Unknown'}`,
        `Total findings: ${selectedSystemVulnerabilities.length}`,
        `Severity breakdown: Critical ${severityCounts.critical}, High ${severityCounts.high}, Medium ${severityCounts.medium}, Low ${severityCounts.low}`,
      ];
      detailLines.forEach((line) => {
        doc.text(line, 14, y);
        y += 8;
      });
      y += 10;

      if (selectedSystemVulnerabilities.length) {
        doc.setFontSize(14);
        doc.text('Vulnerability Findings', 14, y);
        y += 10;

        selectedSystemVulnerabilities.slice(0, 10).forEach((finding) => {
          if (y > 260) {
            doc.addPage();
            y = 20;
          }
          doc.setFontSize(12);
          doc.text(`• [${finding.severity?.toUpperCase() || 'N/A'}] ${finding.type || finding.description || 'Unknown'}`, 14, y);
          y += 8;
          if (finding.description) {
            doc.text(`   ${finding.description}`, 16, y);
            y += 8;
          }
          if (finding.detectedAt) {
            doc.text(`   Detected: ${finding.detectedAt}`, 16, y);
            y += 8;
          }
        });
        y += 6;
      }

      if (Array.isArray(details?.packages) && details.packages.length) {
        doc.setFontSize(14);
        doc.text('Installed Software', 14, y);
        y += 10;
        details.packages.slice(0, 10).forEach((pkg) => {
          if (y > 260) {
            doc.addPage();
            y = 20;
          }
          doc.setFontSize(12);
          doc.text(`• ${pkg.name || 'Unknown'} ${pkg.version || ''} ${pkg.outdated ? '(Outdated)' : ''}`.trim(), 14, y);
          y += 8;
        });
        if (details.packages.length > 10) {
          doc.text(`+ ${details.packages.length - 10} more packages`, 14, y);
          y += 8;
        }
        y += 6;
      }

      if (Array.isArray(details?.ports) && details.ports.length) {
        doc.setFontSize(14);
        doc.text('Open Ports', 14, y);
        y += 10;
        details.ports.slice(0, 10).forEach((port) => {
          if (y > 260) {
            doc.addPage();
            y = 20;
          }
          doc.setFontSize(12);
          doc.text(`• ${port.port || 'unknown'}/${(port.protocol || 'tcp').toUpperCase()} — ${port.service || 'Unknown'} (${port.risk || 'low'})`, 14, y);
          y += 8;
        });
        if (details.ports.length > 10) {
          doc.text(`+ ${details.ports.length - 10} more ports`, 14, y);
          y += 8;
        }
      }
    }

    const filename = selectedSystem === OVERALL_KEY
      ? `secops-overall-report-${new Date().toISOString().slice(0, 10)}.pdf`
      : `secops-system-report-${selectedSystem}-${new Date().toISOString().slice(0, 10)}.pdf`;

    doc.save(filename);
  };

  return (
    <div className="page reports-page">
      <header className="page-copy">
        <h1>Reports</h1>
        <p>Generate PDF reports for individual systems or the full monitored environment.</p>
      </header>

      <section className="panel report-panel">
        <div className="report-controls">
          <label htmlFor="system-select">Report for</label>
          <select
            id="system-select"
            value={selectedSystem}
            onChange={(event) => setSelectedSystem(event.target.value)}
          >
            {systemOptions.map((option) => (
              <option key={option.key} value={option.key}>{option.label}</option>
            ))}
          </select>
          <button type="button" className="primary-button" onClick={generateReport} disabled={selectedSystem !== OVERALL_KEY && loadingDetails}>
            {selectedSystem === OVERALL_KEY ? 'Download Overall Report' : 'Download System Report'}
          </button>
        </div>

        {selectedSystem !== OVERALL_KEY ? (
          <div className="report-summary">
            {loadingDetails ? (
              <p className="muted">Loading system details…</p>
            ) : systemDetails ? (
              <div>
                <p><strong>Hostname:</strong> {systemDetails.hostname}</p>
                <p><strong>IP Address:</strong> {systemDetails.ip_address}</p>
                <p><strong>Status:</strong> {systemDetails.status}</p>
                <p><strong>Last Seen:</strong> {formatTimestamp(systemDetails.timestamp)}</p>
                <p><strong>Installed Packages:</strong> {systemDetails.packages?.length ?? 0}</p>
                <p><strong>Open Ports:</strong> {systemDetails.ports?.length ?? 0}</p>
              </div>
            ) : (
              <p className="muted">No system details available yet.</p>
            )}
          </div>
        ) : (
          <div className="report-summary">
            <p><strong>Total systems monitored:</strong> {stats.totalSystems}</p>
            <p><strong>Online systems:</strong> {stats.onlineSystems}</p>
            <p><strong>Offline systems:</strong> {stats.offlineSystems}</p>
            <p><strong>Vulnerable systems:</strong> {stats.vulnerableSystems}</p>
            <p><strong>Total findings:</strong> {stats.totalFindings}</p>
          </div>
        )}
      </section>
    </div>
  );
}

export default Reports;
