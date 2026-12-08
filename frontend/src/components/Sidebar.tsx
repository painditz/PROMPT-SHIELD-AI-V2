import React from 'react';
import {
  Activity,
  BarChart3,
  FlaskConical,
  LayoutDashboard,
  Radar,
  ScanSearch,
  ScrollText,
  Settings,
  ShieldCheck,
  SplitSquareHorizontal,
} from 'lucide-react';
import type { HealthResponse, PageId } from '../types';

interface SidebarProps {
  activePage: PageId;
  onSelect: (page: PageId) => void;
  health: HealthResponse | null;
}

const NAV_ITEMS: Array<{ id: PageId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'scanner', label: 'Prompt Scanner', icon: ScanSearch },
  { id: 'playground', label: 'LLM Security Playground', icon: SplitSquareHorizontal },
  { id: 'attack-lab', label: 'Attack Laboratory', icon: FlaskConical },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Radar },
  { id: 'evaluation', label: 'Model Evaluation', icon: BarChart3 },
  { id: 'logs', label: 'Security Logs', icon: ScrollText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({ activePage, onSelect, health }: SidebarProps) {
  return (
    <aside className="w-64 shrink-0 border-r border-cyan-500/15 bg-[#070C17]/95 flex flex-col justify-between min-h-screen">
      <div>
        <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="font-bold text-sm tracking-wide text-white">PROMPT SHIELD</div>
            <div className="text-[11px] font-mono text-cyan-400">AI SECURITY V2.0</div>
          </div>
        </div>

        <nav className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSelect(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all cursor-pointer ${
                  active
                    ? 'bg-gradient-to-r from-cyan-500/20 to-blue-600/15 text-cyan-300 border border-cyan-500/35 shadow-sm shadow-cyan-500/10'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800/80 space-y-2.5 text-xs">
        <div className="glass-panel rounded-lg p-3 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              Engine Status
            </span>
            <span className="flex items-center gap-1.5 text-emerald-400 font-mono text-[11px]">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              {health?.status === 'ok' ? 'ONLINE' : 'CONNECTING'}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            Mode: {health?.live_api_configured ? 'LIVE API READY' : 'CONTROLLED SIM'}
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            Models: {health?.loaded_models?.length ?? 0} loaded
          </div>
        </div>
        <div className="text-[11px] text-slate-500 px-1">
          Dev: <span className="text-slate-300">Ashmit Baliyan</span> ·{' '}
          <span className="font-mono text-cyan-400">@painditz</span>
        </div>
      </div>
    </aside>
  );
}
