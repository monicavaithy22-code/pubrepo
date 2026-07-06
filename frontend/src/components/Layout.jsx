import { Link, useLocation } from 'react-router-dom';
import { useEffect, useState } from 'react';
import { getStoredUser } from '../data/secopsData';
import { AlertIcon, ArrowUpIcon, GridIcon, LogoutIcon, MoonIcon, PackageIcon, PortIcon, ReportIcon, ServerIcon, ShieldLogoIcon, SunIcon, UsersIcon } from './Icons';

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: GridIcon },
  { path: '/systems', label: 'Systems', icon: ServerIcon },
  { path: '/software', label: 'Installed Software', icon: PackageIcon },
  { path: '/ports', label: 'Open Ports', icon: PortIcon },
  { path: '/vulnerabilities', label: 'Vulnerabilities', icon: AlertIcon },
  { path: '/reports', label: 'Reports', icon: ReportIcon },
  { path: '/users', label: 'Users', icon: UsersIcon },
];

function Layout({ children }) {
  const location = useLocation();
  const user = getStoredUser();
  const [theme, setTheme] = useState(() => localStorage.getItem('theme') ?? 'dark');
  const profile = {
    name: user.name ?? 'Analyst User',
    email: user.email ?? 'user@secops.io',
    role: user.role ?? 'user',
    title: user.role === 'admin' ? 'Administrator' : 'Analyst',
  };
  const visibleNavItems = navItems.filter((item) => item.path !== '/users' || profile.role === 'admin');

  useEffect(() => {
    document.body.dataset.theme = theme;
    localStorage.setItem('theme', theme);
  }, [theme]);

  const handleLogout = () => {
    sessionStorage.removeItem('token');
    sessionStorage.removeItem('user');
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    window.location.href = '/login';
  };

  const toggleTheme = () => {
    setTheme((current) => (current === 'dark' ? 'light' : 'dark'));
  };

  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div>
          <div className="sidebar-brand">
            <ShieldLogoIcon className="brand-shield" />
            <div>
              <div className="brand-title">SECOPS</div>
              <div className="brand-subtitle">VULNERABILITY MONITOR</div>
            </div>
          </div>

          <div className="theme-toggle-wrap">
            <button type="button" className="theme-toggle-btn" onClick={toggleTheme}>
              {theme === 'dark' ? <SunIcon className="theme-toggle-icon" /> : <MoonIcon className="theme-toggle-icon" />}
              <span>{theme === 'dark' ? 'Light mode' : 'Dark mode'}</span>
            </button>
          </div>

          <nav className="sidebar-nav">
            {visibleNavItems.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.path || location.pathname.startsWith(`${item.path}/`);
              return (
                <Link key={item.path} to={item.path} className={`nav-item ${isActive ? 'active' : ''}`}>
                  <Icon className="nav-icon" />
                  <span className="nav-label">{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="sidebar-user">
            <div className="sidebar-user-name">{profile.name}</div>
            <div className="sidebar-user-role">{profile.title}</div>
          </div>
          <button className="logout-btn" onClick={handleLogout}>
            <LogoutIcon className="logout-icon" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        {children}
        <button type="button" className="back-link up-button" onClick={scrollToTop}>
          <ArrowUpIcon className="back-icon" />
          <span>Up</span>
        </button>
      </main>
    </div>
  );
}

export default Layout;
