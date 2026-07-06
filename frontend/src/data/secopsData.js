export const demoSystems = [
  {
    hostname: 'web-prod-01',
    ip_address: '192.168.1.10',
    os_name: 'Ubuntu',
    os_version: '22.04 LTS',
    kernel: '5.15.0-102-generic',
    uptime: 864000,
    cpu_percent: 45,
    memory_percent: 62,
    disk_percent: 58,
    last_seen: '2026-03-27T16:00:00Z',
    status: 'online',
    dot: 'online',
    assignedTo: ['admin', 'analyst'],
    packages: [
      { name: 'nginx', version: '1.18.0', outdated: true, latest: '1.25.x' },
      { name: 'Node.js', version: '20.11.0', outdated: false },
      { name: 'OpenSSL', version: '1.1.1', outdated: true, latest: '3.x' },
    ],
  },
  {
    hostname: 'db-prod-01',
    ip_address: '192.168.1.20',
    os_name: 'CentOS',
    os_version: '8',
    kernel: '4.18.0-477.el8',
    uptime: 1296000,
    cpu_percent: 78,
    memory_percent: 85,
    disk_percent: 71,
    last_seen: '2026-03-27T15:54:00Z',
    status: 'online',
    dot: 'warning',
    assignedTo: ['admin', 'analyst'],
    packages: [
      { name: 'MySQL', version: '5.7', outdated: true, latest: '8.x' },
      { name: 'Redis', version: '6.0', outdated: true, latest: '7.x' },
      { name: 'OpenSSH', version: '8.0', outdated: false },
    ],
  },
  {
    hostname: 'api-staging-01',
    ip_address: '192.168.2.15',
    os_name: 'Debian',
    os_version: '11',
    kernel: '5.10.0-30-amd64',
    uptime: 432000,
    cpu_percent: 12,
    memory_percent: 34,
    disk_percent: 40,
    last_seen: '2026-03-27T15:42:00Z',
    status: 'online',
    dot: 'online',
    assignedTo: ['admin'],
    packages: [
      { name: 'Node.js', version: '18.16.0', outdated: false },
      { name: 'Docker', version: '25.0', outdated: false },
    ],
  },
  {
    hostname: 'mail-server',
    ip_address: '192.168.1.50',
    os_name: 'Windows Server',
    os_version: '2019',
    kernel: '10.0.17763',
    uptime: 259200,
    cpu_percent: 0,
    memory_percent: 0,
    disk_percent: 91,
    last_seen: '2026-03-26T21:16:00Z',
    status: 'offline',
    dot: 'critical',
    assignedTo: ['admin'],
    packages: [
      { name: 'Exchange', version: '2019 CU11', outdated: true, latest: 'Latest CU' },
      { name: 'IIS', version: '10', outdated: false },
    ],
  },
  {
    hostname: 'dev-workstation',
    ip_address: '192.168.3.100',
    os_name: 'macOS Ventura',
    os_version: '13.5',
    kernel: '22.6.0',
    uptime: 172800,
    cpu_percent: 33,
    memory_percent: 55,
    disk_percent: 48,
    last_seen: '2026-03-27T14:35:00Z',
    status: 'online',
    dot: 'online',
    assignedTo: ['admin'],
    packages: [
      { name: 'Docker Desktop', version: '4.27', outdated: false },
      { name: 'Node.js', version: '22.2.0', outdated: false },
    ],
  },
  {
    hostname: 'proxy-01',
    ip_address: '10.0.0.1',
    os_name: 'Alpine Linux',
    os_version: '3.18',
    kernel: '6.1.0',
    uptime: 345600,
    cpu_percent: 8,
    memory_percent: 22,
    disk_percent: 26,
    last_seen: '2026-03-27T14:12:00Z',
    status: 'online',
    dot: 'online',
    assignedTo: ['admin'],
    packages: [
      { name: 'HAProxy', version: '2.8', outdated: false },
      { name: 'OpenSSL', version: '3.0.8', outdated: false },
    ],
  },
];

export const demoVulnerabilities = [
  { id: 1, hostname: 'web-prod-01', severity: 'medium', type: "Open Port :22", description: 'SSH port 22 exposed to public network', detectedAt: '3/27/2026' },
  { id: 2, hostname: 'web-prod-01', severity: 'high', type: 'Outdated Software', description: 'OpenSSL 1.1.1 has known CVEs — upgrade to 3.x', detectedAt: '3/27/2026' },
  { id: 3, hostname: 'web-prod-01', severity: 'low', type: 'Outdated Software', description: 'nginx 1.18.0 is outdated, latest is 1.25.x', detectedAt: '3/27/2026' },
  { id: 4, hostname: 'db-prod-01', severity: 'high', type: "Open Port :3306", description: 'MySQL port 3306 exposed without IP restriction', detectedAt: '3/27/2026' },
  { id: 5, hostname: 'db-prod-01', severity: 'high', type: 'Outdated Software', description: 'MySQL 5.7 is EOL — upgrade to 8.x', detectedAt: '3/27/2026' },
  { id: 6, hostname: 'db-prod-01', severity: 'medium', type: 'Outdated Software', description: 'Redis 6.0 has known vulnerabilities', detectedAt: '3/27/2026' },
  { id: 7, hostname: 'db-prod-01', severity: 'medium', type: 'High CPU Usage', description: 'CPU usage above 75% threshold', detectedAt: '3/27/2026' },
  { id: 8, hostname: 'db-prod-01', severity: 'medium', type: 'High RAM Usage', description: 'RAM usage above 80% threshold', detectedAt: '3/27/2026' },
  { id: 9, hostname: 'api-staging-01', severity: 'low', type: "Open Port :8080", description: 'Port 8080 open for staging API', detectedAt: '3/27/2026' },
  { id: 10, hostname: 'mail-server', severity: 'high', type: "Open Port :3389", description: 'RDP port 3389 exposed publicly', detectedAt: '3/26/2026' },
  { id: 11, hostname: 'mail-server', severity: 'high', type: "Open Port :23", description: 'Telnet port 23 active — critical security risk', detectedAt: '3/26/2026' },
  { id: 12, hostname: 'mail-server', severity: 'high', type: "Open Port :25", description: 'SMTP relay allows unauthenticated forwarding', detectedAt: '3/26/2026' },
  { id: 13, hostname: 'mail-server', severity: 'medium', type: 'Weak Authentication', description: 'Password policy allows legacy weak passwords', detectedAt: '3/26/2026' },
  { id: 14, hostname: 'mail-server', severity: 'medium', type: 'Missing Patch', description: 'Exchange cumulative update is behind by two releases', detectedAt: '3/26/2026' },
  { id: 15, hostname: 'mail-server', severity: 'low', type: 'Service Banner', description: 'SMTP banner discloses mail server version', detectedAt: '3/26/2026' },
  { id: 16, hostname: 'mail-server', severity: 'low', type: 'Certificate Hygiene', description: 'TLS certificate expires within 21 days', detectedAt: '3/26/2026' },
  { id: 17, hostname: 'dev-workstation', severity: 'low', type: "Open Port :2375", description: 'Docker daemon port 2375 exposed locally', detectedAt: '3/27/2026' },
  { id: 18, hostname: 'dev-workstation', severity: 'medium', type: "Open Port :5173", description: 'Port 5173 open for dev server', detectedAt: '3/27/2026' },
];

export const demoUsers = [
  { id: 1, name: 'Admin User', email: 'admin@secops.io', role: 'admin', title: 'Administrator', password: 'admin123' },
  { id: 2, name: 'John Analyst', email: 'john@secops.io', role: 'user', title: 'Analyst', password: 'analyst123' },
];

const USERS_STORAGE_KEY = 'secops-users';

function roleTitle(role) {
  return role === 'admin' ? 'Administrator' : 'Analyst';
}

function normalizeManagedUser(user, fallbackId) {
  return {
    id: user.id ?? fallbackId,
    name: user.name ?? '',
    email: (user.email ?? '').toLowerCase(),
    role: user.role === 'admin' ? 'admin' : 'user',
    title: roleTitle(user.role),
    password: user.password ?? '',
  };
}

function syncStoredSessionUser(nextUser) {
  try {
    const raw = sessionStorage.getItem('user');
    if (!raw) {
      return;
    }

    const currentUser = JSON.parse(raw);
    if (currentUser.email?.toLowerCase() !== nextUser.email?.toLowerCase()) {
      return;
    }

    sessionStorage.setItem(
      'user',
      JSON.stringify({
        name: nextUser.name,
        email: nextUser.email,
        role: nextUser.role,
      }),
    );
  } catch {
    // Ignore malformed session user state.
  }
}

export function getManagedUsers() {
  try {
    const raw = localStorage.getItem(USERS_STORAGE_KEY);
    if (!raw) {
      return demoUsers.map((user, index) => normalizeManagedUser(user, index + 1));
    }

    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || !parsed.length) {
      return demoUsers.map((user, index) => normalizeManagedUser(user, index + 1));
    }

    return parsed.map((user, index) => normalizeManagedUser(user, index + 1));
  } catch {
    return demoUsers.map((user, index) => normalizeManagedUser(user, index + 1));
  }
}

export function saveManagedUsers(users) {
  const normalized = users.map((user, index) => normalizeManagedUser(user, index + 1));
  localStorage.setItem(USERS_STORAGE_KEY, JSON.stringify(normalized));
  return normalized;
}

export function authenticateUser(email, password) {
  const normalizedEmail = email.trim().toLowerCase();
  return getManagedUsers().find(
    (user) => user.email === normalizedEmail && user.password === password,
  ) ?? null;
}

export function createManagedUser(userInput) {
  const users = getManagedUsers();
  const normalizedEmail = userInput.email.trim().toLowerCase();

  if (users.some((user) => user.email === normalizedEmail)) {
    throw new Error('A user with this email already exists.');
  }

  const nextUser = normalizeManagedUser(
    {
      ...userInput,
      id: Math.max(0, ...users.map((user) => Number(user.id) || 0)) + 1,
      email: normalizedEmail,
    },
    users.length + 1,
  );

  return saveManagedUsers([...users, nextUser]);
}

export function updateManagedUser(userId, updates) {
  const users = getManagedUsers();
  const target = users.find((user) => String(user.id) === String(userId));

  if (!target) {
    throw new Error('User not found.');
  }

  const nextEmail = (updates.email ?? target.email).trim().toLowerCase();
  if (users.some((user) => String(user.id) !== String(userId) && user.email === nextEmail)) {
    throw new Error('A user with this email already exists.');
  }

  const nextUsers = users.map((user) =>
    String(user.id) === String(userId)
      ? normalizeManagedUser(
          {
            ...user,
            ...updates,
            email: nextEmail,
            password: updates.password ? updates.password : user.password,
          },
          user.id,
        )
      : user,
  );

  const saved = saveManagedUsers(nextUsers);
  const updated = saved.find((user) => String(user.id) === String(userId));
  if (updated) {
    syncStoredSessionUser(updated);
  }
  return saved;
}

export function deleteManagedUser(userId) {
  const users = getManagedUsers();
  const nextUsers = users.filter((user) => String(user.id) !== String(userId));
  return saveManagedUsers(nextUsers);
}

function computeStatus(lastSeen) {
  if (!lastSeen) {
    return { status: 'offline', dot: 'critical' };
  }

  const normalized = /[zZ]|[+-]\d{2}:\d{2}$/.test(lastSeen) ? lastSeen : `${lastSeen}Z`;
  const parsed = new Date(normalized);

  if (Number.isNaN(parsed.getTime())) {
    return { status: 'offline', dot: 'critical' };
  }

  const ageMs = Date.now() - parsed.getTime();
  if (ageMs <= 15 * 60 * 1000) {
    return { status: 'online', dot: 'online' };
  }
  if (ageMs <= 60 * 60 * 1000) {
    return { status: 'degraded', dot: 'warning' };
  }
  return { status: 'offline', dot: 'critical' };
}

function normalizeSystem(system) {
  const hasLiveStatus = typeof system.status === 'string' && typeof system.dot === 'string';
  const state = hasLiveStatus ? { status: system.status, dot: system.dot } : computeStatus(system.last_seen);
  const agentKey = system.agent_key || system.agent_id || system.hostname;
  const systemSignature = [
    (system.hostname || '').toLowerCase(),
    (system.os_name || '').toLowerCase(),
    (system.os_version || '').toLowerCase(),
  ].join('|');
  return {
    assignedTo: ['admin'],
    packages: [],
    ports: [],
    ...system,
    agent_key: agentKey,
    system_signature: systemSignature,
    ...state,
  };
}

function canViewSystem(role, system, assignedSystems = []) {
  if (role === 'admin') {
    return true;
  }

  const systemIdentifier = (system.hostname || '').toString().toLowerCase();
  const systemIp = (system.ip_address || '').toString().toLowerCase();
  const matchesAssignedSystems = Array.isArray(assignedSystems) && assignedSystems.some((value) => {
    const normalized = (value || '').toString().trim().toLowerCase();
    return normalized && (normalized === systemIdentifier || normalized === systemIp);
  });

  if (matchesAssignedSystems) {
    return true;
  }

  return Array.isArray(system.assignedTo) && system.assignedTo.includes('analyst');
}

export function getStoredUser() {
  try {
    const raw = sessionStorage.getItem('user');
    return raw ? JSON.parse(raw) : { name: 'Guest User', email: 'guest@secops.io', role: 'user' };
  } catch {
    return { name: 'Guest User', email: 'guest@secops.io', role: 'user' };
  }
}

export function getVisibleSystems(user = { role: 'admin', assigned_systems: [] }, liveSystems = []) {
  const role = typeof user === 'string' ? user : user?.role || 'admin';
  const assignedSystems = typeof user === 'object' && user ? user.assigned_systems || [] : [];

  if (!liveSystems.length) {
    return [];
  }

  const normalized = liveSystems.map((system) => normalizeSystem(system));

  const dedupedSystems = new Map();
  normalized.forEach((system) => {
    const identity = system.system_signature || system.agent_key || system.hostname;
    const existing = dedupedSystems.get(identity);

    if (!existing) {
      dedupedSystems.set(identity, system);
      return;
    }

    const existingTime = existing.last_seen ? new Date(existing.last_seen).getTime() : 0;
    const currentTime = system.last_seen ? new Date(system.last_seen).getTime() : 0;
    if (currentTime > existingTime) {
      dedupedSystems.set(identity, system);
      return;
    }

    if (currentTime === existingTime) {
      const rank = { online: 3, degraded: 2, offline: 1 };
      if ((rank[system.status] || 0) > (rank[existing.status] || 0)) {
        dedupedSystems.set(identity, system);
      }
    }
  });

  return Array.from(dedupedSystems.values())
    .filter((system) => canViewSystem(role, system, assignedSystems))
    .sort((a, b) => {
      const aTime = a.last_seen ? new Date(a.last_seen).getTime() : 0;
      const bTime = b.last_seen ? new Date(b.last_seen).getTime() : 0;
      return bTime - aTime;
    });
}

export function getVisibleVulnerabilities(role = 'admin', findings = [], liveSystems = []) {
  const vulnerabilities = findings;
  if (role === 'admin') {
    return vulnerabilities;
  }

  const visibleHosts = new Set(
    getVisibleSystems({ role }, liveSystems).map((system) => system.agent_key || system.hostname),
  );

  return vulnerabilities.filter((item) => visibleHosts.has(item.agent_key || item.agent_id || item.hostname));
}

export function getGlobalStats(liveSystems = [], vulnerabilities = []) {
  const systems = getVisibleSystems('admin', liveSystems);
  const activeVulnerabilities = vulnerabilities;
  return {
    totalSystems: systems.length,
    onlineSystems: systems.filter((item) => item.status === 'online').length,
    vulnerableSystems: systems.filter((item) => activeVulnerabilities.some((vuln) => (vuln.agent_key || vuln.agent_id || vuln.hostname) === (item.agent_key || item.hostname))).length,
    criticalIssues: activeVulnerabilities.filter((item) => item.severity === 'high').length,
  };
}

export function getSystemVulnerabilityCount(systemKey, findings = []) {
  return findings.filter((item) => (item.agent_key || item.agent_id || item.hostname) === systemKey).length;
}

export function getSystemVulnerabilities(systemKey, findings = []) {
  return findings.filter((item) => (item.agent_key || item.agent_id || item.hostname) === systemKey);
}

export function severityCounts(vulnerabilities) {
  return vulnerabilities.reduce(
    (acc, item) => {
      acc[item.severity] += 1;
      return acc;
    },
    { high: 0, medium: 0, low: 0 },
  );
}
