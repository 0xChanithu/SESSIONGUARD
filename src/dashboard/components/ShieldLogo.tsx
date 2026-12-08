import React from 'react';

interface ShieldLogoProps {
  size?: number;
  status?: 'protected' | 'warning' | 'danger' | 'paused';
  className?: string;
}

export const ShieldLogo: React.FC<ShieldLogoProps> = ({
  size = 32,
  status = 'protected',
  className = '',
}) => {
  const accentColor =
    status === 'danger'
      ? '#ef4444'
      : status === 'warning'
      ? '#f59e0b'
      : status === 'paused'
      ? '#64748b'
      : '#34d399';

  const rimEnd =
    status === 'danger' ? '#dc2626' : status === 'warning' ? '#d97706' : '#3b82f6';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="SessionGuard Shield Logo"
    >
      <defs>
        <linearGradient id={`sgRim-${status}`} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1d4ed8" />
          <stop offset="100%" stopColor={rimEnd} />
        </linearGradient>
        <linearGradient id="sgInner" x1="32" y1="10" x2="32" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f172a" />
          <stop offset="100%" stopColor="#070d1b" />
        </linearGradient>
      </defs>
      <path
        d="M32 4L56 13.5V30.5C56 44.8 45.6 56.8 32 60C18.4 56.8 8 44.8 8 30.5V13.5L32 4Z"
        fill={`url(#sgRim-${status})`}
      />
      <path
        d="M32 9L51 16.5V30.5C51 42.1 42.6 51.8 32 54.6C21.4 51.8 13 42.1 13 30.5V16.5L32 9Z"
        fill="url(#sgInner)"
      />
      {status === 'danger' ? (
        <path
          d="M32 21V34M32 41H32.02"
          stroke={accentColor}
          strokeWidth="4.2"
          strokeLinecap="round"
        />
      ) : (
        <path
          d="M22.5 32.5L29 39L42 25.5"
          stroke={accentColor}
          strokeWidth="4.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  );
};
