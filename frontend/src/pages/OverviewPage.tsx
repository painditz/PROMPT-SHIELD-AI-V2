import React from 'react';
import {
  Activity,
  AlertTriangle,
  Clock,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ActionBadge } from '../components/Badge';
import type { MetricsSummary, PageId } from '../types';

interface OverviewPageProps {
  metrics: MetricsSummary | null;
  onNavigate: (page: PageId) => void;
}

const CHART_COLORS = ['#06B6D4', '#3B82F6', '#8B5CF6', '#F43F5E', '#F59E0B', '#10B981', '#EC4899'];

export function OverviewPage({ metrics, onNavigate }: OverviewPageProps) {
  const total = metrics?.total_analyzed ?? 0;
  const detected = metrics?.detected_attacks ?? 0;
  const blocked = metrics?.blocked_threats ?? 0;
  const safe = metrics?.safe_requests ?? 0;
  const avgLat = metrics?.avg_latency_ms ?? 0;

  const kpis = [
    {
      label: 'Total Analyzed Prompts',
      value: total,
      icon: Activity,
      accent: 'text-cyan-400',
      sub: 'Logged in local SQLite',
    },
    {
      label: 'Detected Attacks',
      value: detected,
      icon: ShieldAlert,
      accent: 'text-amber-400',
      sub: `${metrics?.warned_requests ?? 0} warned · ${blocked} blocked`,
    },
    {
      label: 'Blocked Threats',
      value: blocked,
      icon: AlertTriangle,
      accent: 'text-rose-400',
      sub: total ? `${((blocked / total) * 100).toFixed(1)}% block rate` : 'Awaiting scans',
    },
    {
      label: 'Safe Requests',
      value: safe,
      icon: ShieldCheck,
      accent: 'text-emerald-400',
      sub: total ? `${((safe / total) * 100).toFixed(1)}% pass rate` : 'Awaiting scans',
    },
    {
      label: 'Avg Detection Latency',
      value: `${avgLat.toFixed(2)} ms`,
      icon: Clock,
      accent: 'text-blue-400',
      sub: 'Multi-layer CPU pipeline',
    },
  ];

  const actionBreakdown = [
    { name: 'Block', value: blocked, color: '#F43F5E' },
    { name: 'Warn', value: metrics?.warned_requests ?? 0, color: '#F59E0B' },
    { name: 'Allow', value: safe, color: '#10B981' },
  ].filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security Overview Dashboard</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time telemetry from Prompt Shield AI V2 multi-layer detection & SQLite audit store.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onNavigate('scanner')}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold shadow-lg shadow-cyan-500/20 hover:opacity-95 transition cursor-pointer flex items-center gap-2"
          >
            <Zap className="w-4 h-4" /> Scan Prompt
          </button>
          <button
            onClick={() => onNavigate('attack-lab')}
            className="px-4 py-2 rounded-lg border border-cyan-500/35 text-cyan-300 text-sm font-medium hover:bg-cyan-500/10 transition cursor-pointer"
          >
            Run Attack Lab
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        {kpis.map((k) => {
          const Icon = k.icon;
          return (
            <div key={k.label} className="glass-panel glass-panel-hover rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>{k.label}</span>
                <Icon className={`w-4 h-4 ${k.accent}`} />
              </div>
              <div className={`text-2xl font-bold font-mono mt-2 ${k.accent}`}>{k.value}</div>
              <div className="text-[11px] text-slate-500 mt-1">{k.sub}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel rounded-xl p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">
              Attack Category Distribution
            </h2>
            <span className="text-xs text-slate-500 font-mono">Live SQLite Aggregation</span>
          </div>
          {metrics && metrics.attack_distribution.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={metrics.attack_distribution.slice(0, 8)} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#94A3B8" fontSize={11} />
                  <YAxis type="category" dataKey="category" stroke="#CBD5E1" fontSize={11} width={150} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0A1120', borderColor: '#1E293B', color: '#F1F5F9' }}
                  />
                  <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                    {metrics.attack_distribution.slice(0, 8).map((_, idx) => (
                      <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex flex-col items-center justify-center text-slate-500 text-sm gap-2">
              <p>No analyzed prompts recorded yet in SQLite.</p>
              <button
                onClick={() => onNavigate('attack-lab')}
                className="text-cyan-400 hover:underline cursor-pointer"
              >
                Run the Attack Laboratory suite to generate real telemetry →
              </button>
            </div>
          )}
        </div>

        <div className="glass-panel rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4">
            Enforcement Breakdown
          </h2>
          {actionBreakdown.length > 0 ? (
            <div className="h-64 flex flex-col items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={actionBreakdown}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {actionBreakdown.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0A1120', borderColor: '#1E293B', color: '#F1F5F9' }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex gap-4 text-xs mt-1">
                {actionBreakdown.map((a) => (
                  <span key={a.name} className="flex items-center gap-1.5 text-slate-300">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: a.color }} />
                    {a.name}: {a.value}
                  </span>
                ))}
              </div>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              No enforcement decisions yet.
            </div>
          )}
        </div>
      </div>

      <div className="glass-panel rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">Recent Security Events</h2>
          <button
            onClick={() => onNavigate('logs')}
            className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
          >
            View All Logs →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 pr-4">Request ID</th>
                <th className="py-2.5 pr-4">Action</th>
                <th className="py-2.5 pr-4">Category</th>
                <th className="py-2.5 pr-4">Risk</th>
                <th className="py-2.5 pr-4">Latency</th>
                <th className="py-2.5">Prompt Preview</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {metrics?.recent_events?.length ? (
                metrics.recent_events.slice(0, 6).map((ev) => (
                  <tr key={ev.request_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{ev.request_id}</td>
                    <td className="py-2.5 pr-4">
                      <ActionBadge action={ev.action} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-300">{ev.attack_category}</td>
                    <td className="py-2.5 pr-4 font-mono">{ev.risk_score.toFixed(1)}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">{ev.latency_ms} ms</td>
                    <td className="py-2.5 text-slate-300 truncate max-w-md">{ev.prompt_preview}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500">
                    No events recorded yet. Submit a prompt in Prompt Scanner or Attack Laboratory.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
