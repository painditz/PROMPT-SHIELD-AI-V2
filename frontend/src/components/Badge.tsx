import React from 'react';

export function ActionBadge({ action }: { action: string }) {
  const styles: Record<string, string> = {
    Block: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    Warn: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    Allow: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
        styles[action] ?? 'bg-slate-700/40 text-slate-300 border-slate-600'
      }`}
    >
      {action}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    Critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    Low: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${
        styles[severity] ?? 'bg-slate-800 text-slate-300 border-slate-700'
      }`}
    >
      {severity}
    </span>
  );
}
