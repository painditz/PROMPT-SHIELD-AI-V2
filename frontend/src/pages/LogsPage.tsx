import React, { useEffect, useState } from 'react';
import { Download, RefreshCw, Search } from 'lucide-react';
import { api } from '../api/client';
import { ActionBadge } from '../components/Badge';
import type { AttackCategoryMeta, LogRecord } from '../types';

export function LogsPage({ categories }: { categories: AttackCategoryMeta[] }) {
  const [logs, setLogs] = useState<LogRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [action, setAction] = useState('All');
  const [category, setCategory] = useState('All');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<LogRecord | null>(null);
  const [loading, setLoading] = useState(false);

  async function fetchLogs() {
    setLoading(true);
    try {
      const res = await api.logs({ action, category, search, limit: 150 });
      setLogs(res.items);
      setTotal(res.total);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void fetchLogs();
  }, [action, category]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Event Logs</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            SQLite-persisted security telemetry ({total} matching records). Confidential tokens are automatically masked.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={api.exportLogsUrl('csv', { action, category, search })}
            className="px-3.5 py-2 rounded-lg border border-cyan-500/40 text-cyan-300 text-xs font-medium hover:bg-cyan-500/10 flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Export CSV
          </a>
          <a
            href={api.exportLogsUrl('json', { action, category, search })}
            download="prompt_shield_security_logs.json"
            className="px-3.5 py-2 rounded-lg border border-blue-500/40 text-blue-300 text-xs font-medium hover:bg-blue-500/10 flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Export JSON
          </a>
        </div>
      </div>

      <div className="glass-panel rounded-xl p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-52">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchLogs()}
            placeholder="Search request ID, prompt preview, or explanation..."
            className="w-full bg-[#05080F] border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100"
          />
        </div>

        <select
          value={action}
          onChange={(e) => setAction(e.target.value)}
          className="bg-[#05080F] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="All">All Actions</option>
          <option value="Block">Block</option>
          <option value="Warn">Warn</option>
          <option value="Allow">Allow</option>
        </select>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="bg-[#05080F] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="All">All Categories</option>
          <option value="benign">benign</option>
          <option value="ambiguous">ambiguous</option>
          {categories.map((c) => (
            <option key={c.id} value={c.id}>
              {c.id}
            </option>
          ))}
        </select>

        <button
          onClick={fetchLogs}
          className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      <div className="glass-panel rounded-xl p-5 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2.5 pr-3">Timestamp</th>
              <th className="py-2.5 pr-3">Request ID</th>
              <th className="py-2.5 pr-3">Action</th>
              <th className="py-2.5 pr-3">Category</th>
              <th className="py-2.5 pr-3">Risk</th>
              <th className="py-2.5 pr-3">Source</th>
              <th className="py-2.5">Prompt Preview</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {logs.length ? (
              logs.map((row) => (
                <tr
                  key={row.request_id}
                  onClick={() => setSelected(row)}
                  className="hover:bg-slate-800/35 cursor-pointer"
                >
                  <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">
                    {row.timestamp.replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{row.request_id}</td>
                  <td className="py-2.5 pr-3">
                    <ActionBadge action={row.action} />
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-amber-300">{row.attack_category}</td>
                  <td className="py-2.5 pr-3 font-mono">{row.risk_score.toFixed(1)}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{row.source}</td>
                  <td className="py-2.5 text-slate-300 max-w-md truncate">{row.prompt_preview}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-500">
                  No matching security logs found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="glass-panel rounded-xl p-5 border-cyan-500/35 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-mono text-cyan-300 font-semibold">Event Detail: {selected.request_id}</span>
            <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-white cursor-pointer">
              Close
            </button>
          </div>
          <div className="text-slate-300">
            <strong>Explanation:</strong> {selected.explanation}
          </div>
          <div className="text-emerald-300">
            <strong>Mitigation:</strong> {selected.recommended_mitigation}
          </div>
          <div className="font-mono text-slate-400">
            Methods: {selected.triggered_methods.join(', ')} · Model: {selected.model_used} · Latency:{' '}
            {selected.latency_ms} ms
          </div>
        </div>
      )}
    </div>
  );
}
