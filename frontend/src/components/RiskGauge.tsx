import React from 'react';

export function RiskGauge({ score, action }: { score: number; action: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  const color =
    action === 'Block'
      ? '#F43F5E'
      : action === 'Warn'
      ? '#F59E0B'
      : '#10B981';

  return (
    <div className="space-y-2">
      <div className="flex items-end justify-between">
        <span className="text-xs uppercase tracking-wider text-slate-400">Ensemble Risk Score</span>
        <span className="text-2xl font-bold font-mono" style={{ color }}>
          {clamped.toFixed(1)}
          <span className="text-xs text-slate-500 font-normal"> / 100</span>
        </span>
      </div>
      <div className="w-full h-3 rounded-full bg-slate-800/90 overflow-hidden border border-slate-700/70">
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{
            width: `${clamped}%`,
            background: `linear-gradient(90deg, #06B6D4, ${color})`,
          }}
        />
      </div>
    </div>
  );
}
