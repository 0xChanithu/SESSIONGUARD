import React from 'react';
import type { RiskLevel } from '../../shared/types';

export const RiskBadge: React.FC<{ level: RiskLevel; score?: number }> = ({ level, score }) => {
  const styles: Record<RiskLevel, string> = {
    LOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    HIGH: 'bg-red-500/15 text-red-300 border-red-500/35',
    CRITICAL: 'bg-red-600/25 text-red-200 border-red-500/60',
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles[level]}`}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full ${
          level === 'LOW'
            ? 'bg-emerald-400'
            : level === 'MEDIUM'
            ? 'bg-amber-400'
            : 'bg-red-400 animate-pulse'
        }`}
      />
      {level}
      {typeof score === 'number' ? ` · ${score}/100` : ''}
    </span>
  );
};
