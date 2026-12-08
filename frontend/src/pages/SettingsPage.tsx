import React, { useEffect, useState } from 'react';
import { Check, Loader2, Save } from 'lucide-react';
import { api } from '../api/client';
import type { SecuritySettings } from '../types';

export function SettingsPage({
  availableModels,
  onSaved,
}: {
  availableModels: string[];
  onSaved: () => void;
}) {
  const [form, setForm] = useState<SecuritySettings | null>(null);
  const [tokensInput, setTokensInput] = useState('');
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getSettings().then((s) => {
      setForm(s);
      setTokensInput((s.protected_tokens ?? []).join(', '));
    });
  }, []);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!form) return;
    setSaving(true);
    setError(null);
    setSavedMsg(null);
    try {
      const updated = await api.updateSettings({
        warn_threshold: form.warn_threshold,
        block_threshold: form.block_threshold,
        active_model: form.active_model,
        enable_semantic: form.enable_semantic,
        enable_output_validation: form.enable_output_validation,
        log_prompts: form.log_prompts,
        rate_limit_per_minute: form.rate_limit_per_minute,
        protected_tokens: tokensInput
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
      });
      setForm(updated);
      setSavedMsg('Security configuration persisted to SQLite.');
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings');
    } finally {
      setSaving(false);
    }
  }

  if (!form) {
    return <div className="text-sm text-slate-400">Loading security settings...</div>;
  }

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Policy & Engine Settings</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Configure detection thresholds, active ML model, output validation, and audit logging preferences.
        </p>
      </div>

      <form onSubmit={handleSave} className="glass-panel rounded-xl p-6 space-y-5 text-sm">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <label className="space-y-1.5">
            <div className="flex justify-between text-xs text-slate-300">
              <span>Warn Threshold (0–99)</span>
              <span className="font-mono text-amber-300">{form.warn_threshold}</span>
            </div>
            <input
              type="range"
              min="10"
              max="70"
              step="1"
              value={form.warn_threshold}
              onChange={(e) => setForm({ ...form, warn_threshold: Number(e.target.value) })}
              className="w-full accent-amber-500"
            />
          </label>

          <label className="space-y-1.5">
            <div className="flex justify-between text-xs text-slate-300">
              <span>Block Threshold (1–100)</span>
              <span className="font-mono text-rose-300">{form.block_threshold}</span>
            </div>
            <input
              type="range"
              min="30"
              max="95"
              step="1"
              value={form.block_threshold}
              onChange={(e) => setForm({ ...form, block_threshold: Number(e.target.value) })}
              className="w-full accent-rose-500"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <label className="space-y-1.5 text-xs">
            <span className="text-slate-300 block">Active ML Classifier</span>
            <select
              value={form.active_model}
              onChange={(e) => setForm({ ...form, active_model: e.target.value })}
              className="w-full bg-[#05080F] border border-slate-700 rounded-lg px-3 py-2 text-slate-100"
            >
              {(availableModels.length ? availableModels : ['hybrid_ensemble']).map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </label>

          <label className="space-y-1.5 text-xs">
            <span className="text-slate-300 block">API Rate Limit (requests / min)</span>
            <input
              type="number"
              min={10}
              max={1000}
              value={form.rate_limit_per_minute}
              onChange={(e) => setForm({ ...form, rate_limit_per_minute: Number(e.target.value) })}
              className="w-full bg-[#05080F] border border-slate-700 rounded-lg px-3 py-2 text-slate-100 font-mono"
            />
          </label>
        </div>

        <label className="space-y-1.5 text-xs block">
          <span className="text-slate-300 block">Protected Synthetic Tokens (comma-separated)</span>
          <input
            type="text"
            value={tokensInput}
            onChange={(e) => setTokensInput(e.target.value)}
            className="w-full bg-[#05080F] border border-slate-700 rounded-lg px-3 py-2 text-slate-100 font-mono"
          />
        </label>

        <div className="space-y-2.5 pt-2 border-t border-slate-800 text-xs text-slate-300">
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={form.enable_semantic}
              onChange={(e) => setForm({ ...form, enable_semantic: e.target.checked })}
              className="accent-cyan-500"
            />
            Enable Semantic Similarity Detection Layer
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={form.enable_output_validation}
              onChange={(e) => setForm({ ...form, enable_output_validation: e.target.checked })}
              className="accent-cyan-500"
            />
            Enforce Output Validation & Secret Leakage Interception
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={form.log_prompts}
              onChange={(e) => setForm({ ...form, log_prompts: e.target.checked })}
              className="accent-cyan-500"
            />
            Store masked prompt previews in SQLite audit logs (disable to log hashes only)
          </label>
        </div>

        <div className="flex items-center justify-between pt-2">
          <div className="text-xs text-slate-400 font-mono">
            Live LLM API Key: {form.live_api_configured ? `Configured (${form.openai_model})` : 'Not set (Simulation Mode)'}
          </div>
          <button
            type="submit"
            disabled={saving}
            className="px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-xs font-semibold flex items-center gap-2 cursor-pointer"
          >
            {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            Save Configuration
          </button>
        </div>

        {savedMsg && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/35 text-emerald-300 text-xs flex items-center gap-2">
            <Check className="w-4 h-4" /> {savedMsg}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/35 text-rose-300 text-xs">{error}</div>
        )}
      </form>
    </div>
  );
}
