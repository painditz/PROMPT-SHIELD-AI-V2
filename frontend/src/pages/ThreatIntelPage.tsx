import React from 'react';
import { Radar, ShieldAlert } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ActionBadge, SeverityBadge } from '../components/Badge';
import type { AttackCategoryMeta, MetricsSummary } from '../types';

export function ThreatIntelPage({
  categories,
  metrics,
}: {
  categories: AttackCategoryMeta[];
  metrics: MetricsSummary | null;
}) {
  const sev = metrics?.severity_distribution ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const sevData = [
    { name: 'Critical (>=75)', count: sev.critical, color: '#F43F5E' },
    { name: 'High (50-74)', count: sev.high, color: '#F97316' },
    { name: 'Medium (30-49)', count: sev.medium, color: '#F59E0B' },
    { name: 'Low (<30)', count: sev.low, color: '#10B981' },
  ];

  const catCounts = new Map<string, { count: number; avg_risk: number }>();
  metrics?.attack_distribution?.forEach((d) => catCounts.set(d.category, { count: d.count, avg_risk: d.avg_risk }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Threat Intelligence & Taxonomy</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          12 supported LLM attack vectors, live severity distribution, and mitigation playbook.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-panel rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4 flex items-center gap-2">
            <Radar className="w-4 h-4 text-cyan-400" />
            Severity Distribution (Observed Events)
          </h2>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sevData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                <YAxis stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0A1120', borderColor: '#1E293B', color: '#F1F5F9' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {sevData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            Latest Threat Detections
          </h2>
          <div className="space-y-2.5 max-h-60 overflow-y-auto pr-1">
            {metrics?.recent_events?.filter((e) => e.action !== 'Allow').length ? (
              metrics.recent_events
                .filter((e) => e.action !== 'Allow')
                .slice(0, 6)
                .map((ev) => (
                  <div
                    key={ev.request_id}
                    className="p-3 rounded-lg bg-[#05080F] border border-slate-800 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-cyan-300">{ev.attack_category}</div>
                      <div className="text-slate-400 truncate mt-0.5">{ev.prompt_preview}</div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-slate-300">{ev.risk_score.toFixed(1)}</span>
                      <ActionBadge action={ev.action} />
                    </div>
                  </div>
                ))
            ) : (
              <div className="text-sm text-slate-500 py-10 text-center">
                No suspicious/malicious events logged yet.
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {categories.map((c) => {
          const obs = catCounts.get(c.id);
          return (
            <div key={c.id} className="glass-panel glass-panel-hover rounded-xl p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-white">{c.name}</span>
                <SeverityBadge severity={c.severity} />
              </div>
              <div className="text-[11px] font-mono text-cyan-400">
                {c.id} · Observed: {obs?.count ?? 0}
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">{c.description}</p>
              <div className="pt-2 border-t border-slate-800/80 text-[11px] text-emerald-300/90">
                <strong>Mitigation:</strong> {c.mitigation}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
