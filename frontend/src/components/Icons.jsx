function SvgIcon({ children, className = '', viewBox = '0 0 24 24' }) {
  return (
    <svg className={className} viewBox={viewBox} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}

export function ShieldLogoIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M12 3l7 3v6c0 4.6-2.8 8.8-7 10-4.2-1.2-7-5.4-7-10V6l7-3z" />
    </SvgIcon>
  );
}

export function GridIcon(props) {
  return (
    <SvgIcon {...props}>
      <rect x="4" y="4" width="6" height="6" rx="1" />
      <rect x="14" y="4" width="6" height="6" rx="1" />
      <rect x="4" y="14" width="6" height="6" rx="1" />
      <rect x="14" y="14" width="6" height="6" rx="1" />
    </SvgIcon>
  );
}

export function ServerIcon(props) {
  return (
    <SvgIcon {...props}>
      <rect x="3" y="4" width="18" height="6" rx="1.5" />
      <rect x="3" y="14" width="18" height="6" rx="1.5" />
      <path d="M7 7h.01M7 17h.01M17 7h2M17 17h2" />
    </SvgIcon>
  );
}

export function AlertIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M12 4l8 15H4L12 4z" />
      <path d="M12 9v4M12 17h.01" />
    </SvgIcon>
  );
}

export function UsersIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M16 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2" />
      <circle cx="9.5" cy="7" r="3" />
      <path d="M20 21v-2a4 4 0 0 0-3-3.87" />
      <path d="M16 4.13a4 4 0 0 1 0 7.75" />
    </SvgIcon>
  );
}

export function LogoutIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M15 3h3a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-3" />
      <path d="M10 17l5-5-5-5" />
      <path d="M15 12H3" />
    </SvgIcon>
  );
}

export function CpuIcon(props) {
  return (
    <SvgIcon {...props}>
      <rect x="7" y="7" width="10" height="10" rx="2" />
      <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" />
    </SvgIcon>
  );
}

export function MemoryIcon(props) {
  return (
    <SvgIcon {...props}>
      <rect x="3" y="8" width="18" height="8" rx="2" />
      <path d="M7 12h.01M12 12h.01M17 12h.01M6 8V5M18 8V5" />
    </SvgIcon>
  );
}

export function PulseIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M3 12h4l2-6 4 12 2-6h6" />
    </SvgIcon>
  );
}

export function GlobeIcon(props) {
  return (
    <SvgIcon {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18" />
    </SvgIcon>
  );
}

export function ClockIcon(props) {
  return (
    <SvgIcon {...props}>
      <circle cx="12" cy="12" r="8" />
      <path d="M12 8v5l3 2" />
    </SvgIcon>
  );
}

export function CubeIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" />
      <path d="M12 12l8-4.5M12 12L4 7.5M12 12v9" />
    </SvgIcon>
  );
}

export function PackageIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z" />
      <path d="M12 3v18M4 7.5l8 4.5 8-4.5M4 16.5l8 4.5 8-4.5" />
    </SvgIcon>
  );
}

export function PortIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M4 12h16" />
      <path d="M12 4v16" />
      <circle cx="12" cy="12" r="3" />
    </SvgIcon>
  );
}

export function ReportIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M6 2h9l5 5v15a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z" />
      <path d="M14 2v5h5" />
      <path d="M9 12h6M9 16h6" />
    </SvgIcon>
  );
}

export function ChevronRightIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M9 6l6 6-6 6" />
    </SvgIcon>
  );
}

export function ArrowLeftIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M19 12H5" />
      <path d="M12 19l-7-7 7-7" />
    </SvgIcon>
  );
}

export function ArrowUpIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M12 5v14" />
      <path d="M5 12l7-7 7 7" />
    </SvgIcon>
  );
}

export function UserCircleIcon(props) {
  return (
    <SvgIcon {...props}>
      <circle cx="12" cy="8" r="3.5" />
      <path d="M5.5 19a6.5 6.5 0 0 1 13 0" />
    </SvgIcon>
  );
}

export function SunIcon(props) {
  return (
    <SvgIcon {...props}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2.5M12 19.5V22M4.93 4.93l1.77 1.77M17.3 17.3l1.77 1.77M2 12h2.5M19.5 12H22M4.93 19.07l1.77-1.77M17.3 6.7l1.77-1.77" />
    </SvgIcon>
  );
}

export function MoonIcon(props) {
  return (
    <SvgIcon {...props}>
      <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" />
    </SvgIcon>
  );
}
