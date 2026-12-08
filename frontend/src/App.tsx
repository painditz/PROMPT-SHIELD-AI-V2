import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api/client';
import { Sidebar } from './components/Sidebar';
import { AttackLabPage } from './pages/AttackLabPage';
import { LogsPage } from './pages/LogsPage';
import { ModelEvalPage } from './pages/ModelEvalPage';
import { OverviewPage } from './pages/OverviewPage';
import { PlaygroundPage } from './pages/PlaygroundPage';
import { ScannerPage } from './pages/ScannerPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import type {
  AttackCategoryMeta,
  HealthResponse,
  MetricsSummary,
  ModelInfoResponse,
  PageId,
} from './types';

const VALID_PAGES: PageId[] = [
  'overview',
  'scanner',
  'playground',
  'attack-lab',
  'threat-intel',
  'evaluation',
  'logs',
  'settings',
];

function initialPage(): PageId {
  const param = new URLSearchParams(window.location.search).get('page') as PageId | null;
  return param && VALID_PAGES.includes(param) ? param : 'overview';
}

export default function App() {
  const [page, setPage] = useState<PageId>(initialPage);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [categories, setCategories] = useState<AttackCategoryMeta[]>([]);
  const [modelInfo, setModelInfo] = useState<ModelInfoResponse | null>(null);

  const refreshTelemetry = useCallback(async () => {
    try {
      const [h, m] = await Promise.all([api.health(), api.metrics()]);
      setHealth(h);
      setMetrics(m);
    } catch {
      // Backend may be starting
    }
  }, []);

  useEffect(() => {
    void refreshTelemetry();
    api.attackCategories().then((r) => setCategories(r.categories)).catch(() => {});
    api.modelInfo().then(setModelInfo).catch(() => {});
  }, [refreshTelemetry]);

  const availableModels = health?.loaded_models ?? modelInfo?.available_models ?? [];

  return (
    <div className="min-h-screen flex bg-[#05080F] text-slate-100 cyber-grid">
      <Sidebar activePage={page} onSelect={setPage} health={health} />

      <main className="flex-1 min-w-0 p-6 lg:p-8 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {page === 'overview' && <OverviewPage metrics={metrics} onNavigate={setPage} />}
          {page === 'scanner' && (
            <ScannerPage availableModels={availableModels} onAnalyzed={refreshTelemetry} />
          )}
          {page === 'playground' && (
            <PlaygroundPage
              liveApiAvailable={Boolean(health?.live_api_configured)}
              onCompared={refreshTelemetry}
            />
          )}
          {page === 'attack-lab' && <AttackLabPage onExecuted={refreshTelemetry} />}
          {page === 'threat-intel' && <ThreatIntelPage categories={categories} metrics={metrics} />}
          {page === 'evaluation' && <ModelEvalPage info={modelInfo} />}
          {page === 'logs' && <LogsPage categories={categories} />}
          {page === 'settings' && (
            <SettingsPage
              availableModels={availableModels}
              onSaved={() => {
                void refreshTelemetry();
                api.modelInfo().then(setModelInfo).catch(() => {});
              }}
            />
          )}
        </div>
      </main>
    </div>
  );
}
