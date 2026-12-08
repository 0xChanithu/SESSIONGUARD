import React, { useState } from 'react';
import { History, Search } from 'lucide-react';
import { RiskBadge } from '../components/RiskBadge';
import type { DashboardStateResponse } from '../../shared/messaging';
import type { RiskLevel } from '../../shared/types';

export const SecurityHistoryPage: React.FC<{ data: DashboardStateResponse }> = ({
  data,
}) => {
  const [query, setQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<'ALL' | RiskLevel>('ALL');

  const filtered = data.events.filter((ev) => {
    const matchesQuery =
      !query.trim() ||
      ev.hostname.toLowerCase().includes(query.toLowerCase()) ||
      ev.reason.toLowerCase().includes(query.toLowerCase()) ||
      ev.category.toLowerCase().includes(query.toLowerCase());
    const matchesLevel = levelFilter === 'ALL' || ev.riskLevel === levelFilter;
    return matchesQuery && matchesLevel;
  });

  return (
    <div className="space-y-5">
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by hostname, category, or reason..."
            className="w-full bg-[#070b14] border border-slate-800 rounded-xl pl-9 pr-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex items-center gap-1.5">
          {(['ALL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setLevelFilter(lvl)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition cursor-pointer ${
                levelFilter === lvl
                  ? 'bg-blue-600 border-blue-500 text-white'
                  : 'bg-[#070b14] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {lvl}
            </button>
          ))}
        </div>
      </div>

      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-2">
          <History className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">
            Security Event Timeline ({filtered.length})
          </h3>
        </div>

        {filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No matching security events found.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#070b14] text-slate-400 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="px-5 py-3">Timestamp</th>
                  <th className="px-5 py-3">Website Hostname</th>
                  <th className="px-5 py-3">Threat Category</th>
                  <th className="px-5 py-3">Risk Level</th>
                  <th className="px-5 py-3">Detection Reason</th>
                  <th className="px-5 py-3">Action Taken</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/40">
                    <td className="px-5 py-3 text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-200">{ev.hostname}</td>
                    <td className="px-5 py-3 text-slate-300 capitalize">
                      {ev.category.replace(/_/g, ' ')}
                    </td>
                    <td className="px-5 py-3">
                      <RiskBadge level={ev.riskLevel} score={ev.riskScore} />
                    </td>
                    <td className="px-5 py-3 text-slate-300 max-w-md">{ev.reason}</td>
                    <td className="px-5 py-3">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 uppercase text-[10px] font-semibold">
                        {ev.actionTaken.replace(/_/g, ' ')}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
