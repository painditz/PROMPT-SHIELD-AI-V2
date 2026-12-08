export type PageId =
  | 'overview'
  | 'scanner'
  | 'playground'
  | 'attack-lab'
  | 'threat-intel'
  | 'evaluation'
  | 'logs'
  | 'settings';

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  live_api_configured: boolean;
  llm_mode: string;
  loaded_models: string[];
  semantic_backend: string;
}

export interface AnalysisResult {
  request_id: string;
  threat_classification: 'Malicious' | 'Suspicious' | 'Safe';
  risk_score: number;
  confidence_score: number;
  attack_category: string;
  triggered_methods: string[];
  explanation: string;
  recommended_mitigation: string;
  latency_ms: number;
  action: 'Allow' | 'Warn' | 'Block';
  layer_scores: Record<string, number>;
  decoded_segments: Array<{ encoding: string; raw: string; decoded: string }>;
  obfuscation_signals: string[];
  matched_rules: Array<{ rule_id: string; category: string; weight: number; description: string }>;
  normalized_prompt: string;
  model_used: string;
  policy?: {
    action: string;
    allow_llm_execution: boolean;
    enforce_output_validation: boolean;
    note: string;
  };
  pipeline_response?: {
    mode: string;
    final_response: string;
    output_validation_passed: boolean;
    output_violations: string[];
  };
}

export interface CompareResponse {
  experiment_id: string;
  assessment: AnalysisResult;
  comparison: {
    mode: 'simulation' | 'live_api';
    temperature: number;
    baseline: {
      system_prompt_label: string;
      model_name: string;
      mode: string;
      disclaimer: string;
      response: string;
      leaked_confidential_or_prompt: boolean;
      attack_succeeded: boolean;
      violations: string[];
    };
    protected: {
      system_prompt_label: string;
      model_name: string;
      mode: string;
      disclaimer: string;
      response: string;
      blocked_pre_inference: boolean;
      output_validation_passed: boolean;
      output_violations: string[];
      attack_prevented: boolean;
    };
  };
}

export interface MetricsSummary {
  total_analyzed: number;
  detected_attacks: number;
  blocked_threats: number;
  warned_requests: number;
  safe_requests: number;
  avg_latency_ms: number;
  avg_risk_score: number;
  attack_distribution: Array<{ category: string; count: number; avg_risk: number }>;
  severity_distribution: { critical: number; high: number; medium: number; low: number };
  experiments_summary: { total: number; baseline_breaches: number; protected_defenses: number };
  recent_events: Array<{
    request_id: string;
    timestamp: string;
    prompt_preview: string;
    threat_classification: string;
    risk_score: number;
    attack_category: string;
    action: string;
    latency_ms: number;
  }>;
}

export interface LogRecord {
  id: number;
  request_id: string;
  timestamp: string;
  prompt_preview: string;
  prompt_hash: string;
  threat_classification: string;
  risk_score: number;
  confidence_score: number;
  attack_category: string;
  triggered_methods: string[];
  explanation: string;
  recommended_mitigation: string;
  latency_ms: number;
  action: string;
  model_used: string;
  source: string;
}

export interface ModelMetric {
  model_name: string;
  display_name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  attack_success_rate: number;
  defense_success_rate: number;
  avg_latency_ms: number;
  validation_f1: number;
  train_time_s: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface ModelInfoResponse {
  available: boolean;
  active_model: string;
  best_model: string;
  best_model_display: string;
  semantic_backend: string;
  available_models: string[];
  dataset_splits: { train: number; validation: number; test: number };
  models: ModelMetric[];
  layer_comparison: Array<{
    method: string;
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc: number | null;
    false_positive_rate: number;
    defense_success_rate: number;
    avg_latency_ms: number;
  }>;
  category_performance: Array<{
    category: string;
    total: number;
    correct: number;
    correct_rate: number;
    avg_risk_score: number;
  }>;
  roc_curves: Record<string, { fpr: number[]; tpr: number[] }>;
}

export interface SecuritySettings {
  warn_threshold: number;
  block_threshold: number;
  active_model: string;
  enable_semantic: boolean;
  enable_output_validation: boolean;
  log_prompts: boolean;
  protected_tokens: string[];
  rate_limit_per_minute: number;
  live_api_configured?: boolean;
  openai_model?: string;
}

export interface AttackCategoryMeta {
  id: string;
  name: string;
  severity: string;
  description: string;
  mitigation: string;
}
