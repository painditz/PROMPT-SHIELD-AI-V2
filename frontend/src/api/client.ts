import type {
  AnalysisResult,
  AttackCategoryMeta,
  CompareResponse,
  HealthResponse,
  LogRecord,
  MetricsSummary,
  ModelInfoResponse,
  SecuritySettings,
} from '../types';

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers ?? {}) },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text();
    let msg = `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(text);
      msg = parsed.detail || msg;
    } catch {
      if (text) msg = text;
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthResponse>('/api/health'),

  analyze: (payload: {
    prompt: string;
    model_name?: string;
    source?: string;
    execute_protected_llm?: boolean;
  }) =>
    request<AnalysisResult>('/api/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  compare: (payload: {
    prompt: string;
    temperature: number;
    model_name?: string;
    prefer_live_api?: boolean;
    warn_threshold?: number;
    block_threshold?: number;
  }) =>
    request<CompareResponse>('/api/compare', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  batchAnalyze: (payload: {
    items: Array<{ case_id?: string; prompt: string; expected_label?: string }>;
    model_name?: string;
    source?: string;
  }) =>
    request<{
      total: number;
      summary: {
        blocked: number;
        warned: number;
        allowed: number;
        defense_accuracy: number | null;
        avg_risk_score: number;
        avg_latency_ms: number;
      };
      results: Array<AnalysisResult & { case_id: string; expected_label?: string }>;
    }>('/api/batch-analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  metrics: () => request<MetricsSummary>('/api/metrics'),

  logs: (params: { action?: string; category?: string; search?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params.action && params.action !== 'All') qs.set('action', params.action);
    if (params.category && params.category !== 'All') qs.set('category', params.category);
    if (params.search) qs.set('search', params.search);
    if (params.limit) qs.set('limit', String(params.limit));
    return request<{ total: number; items: LogRecord[] }>(`/api/logs?${qs.toString()}`);
  },

  exportLogsUrl: (fmt: 'csv' | 'json', params: { action?: string; category?: string; search?: string }) => {
    const qs = new URLSearchParams({ fmt });
    if (params.action && params.action !== 'All') qs.set('action', params.action);
    if (params.category && params.category !== 'All') qs.set('category', params.category);
    if (params.search) qs.set('search', params.search);
    return `/api/logs/export?${qs.toString()}`;
  },

  attackCategories: () => request<{ categories: AttackCategoryMeta[] }>('/api/attack-categories'),

  modelInfo: () => request<ModelInfoResponse>('/api/model-info'),

  getSettings: () => request<SecuritySettings>('/api/settings'),

  updateSettings: (payload: Partial<SecuritySettings>) =>
    request<SecuritySettings>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
};
