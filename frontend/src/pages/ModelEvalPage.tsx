import React, { useMemo, useState } from 'react';
import { Award, BarChart3 } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ModelInfoResponse } from '../types';

const LINE_COLORS = ['#06B6D4', '#3B82F6', '#8B5CF6', '#F59E0B', '#10B981'];

export function ModelEvalPage({ info }: { info: ModelInfoResponse | null }) {
  const [selectedModel, setSelectedModel] = useState<string>('');

  const activeMetric = useMemo(() => {
    if (!info?.models?.length) return null;
    const key = selectedModel || info.best_model;
    return info.models.find((m) => m.model_name === key) ?? info.models[0];
  }, [info, selectedModel]);

  const rocSeries = useMemo(() => {
    if (!info?.roc_curves || !info.models.length) return [];
    // Sample 21 evenly spaced FPR grid points from [0, 1] and interpolate TPR for clean multi-line comparison
    const grid = Array.from({ length: 21 }, (_, i) => Number((i * 0.05).toFixed(2)));
    return grid.map((fprTarget) => {
      const point: Record<string, number> = { fpr: fprTarget };
      info.models.forEach((m) => {
        const curve = info.roc_curves[m.model_name];
        if (!curve) return;
        let bestTpr = 0;
        for (let i = 0; i < curve.fpr.length; i++) {
          if (curve.fpr[i] <= fprTarget + 1e-6) {
            bestTpr = Math.max(bestTpr, curve.tpr[i]);
          }
        }
        point[m.model_name] = Number(bestTpr.toFixed(4));
      });
      return point;
    });
  }, [info]);

  if (!info || !info.available) {
    return (
      <div className="glass-panel rounded-xl p-8 text-center text-slate-400">
        Model evaluation artifacts not loaded yet. Run <code className="text-cyan-300">evaluation/train_and_evaluate.py</code>.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Model Evaluation & Ablation</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Held-out leakage-free test metrics ({info.dataset_splits.train} train / {info.dataset_splits.validation} val /{' '}
            {info.dataset_splits.test} test samples).
          </p>
        </div>
        <div className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-emerald-500/10 border border-emerald-500/35 text-xs text-emerald-300">
          <Award className="w-4 h-4" />
          Selected Best: <strong>{info.best_model_display}</strong>
        </div>
      </div>

      <div className="glass-panel rounded-xl p-5 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4 flex items-center gap-2">
          <BarChart3 className="w-4 h-4 text-cyan-400" />
          Classifier Benchmark Comparison
        </h2>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2.5 pr-3">Model</th>
              <th className="py-2.5 pr-3">Accuracy</th>
              <th className="py-2.5 pr-3">Precision</th>
              <th className="py-2.5 pr-3">Recall</th>
              <th className="py-2.5 pr-3">F1-Score</th>
              <th className="py-2.5 pr-3">ROC-AUC</th>
              <th className="py-2.5 pr-3">FPR</th>
              <th className="py-2.5 pr-3">FNR (ASR)</th>
              <th className="py-2.5 pr-3">DSR</th>
              <th className="py-2.5">Avg Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {info.models.map((m) => (
              <tr
                key={m.model_name}
                onClick={() => setSelectedModel(m.model_name)}
                className={`cursor-pointer transition ${
                  activeMetric?.model_name === m.model_name ? 'bg-cyan-500/10' : 'hover:bg-slate-800/35'
                }`}
              >
                <td className="py-2.5 pr-3 font-medium text-white">
                  {m.display_name}
                  {m.model_name === info.best_model && (
                    <span className="ml-2 text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300">
                      BEST
                    </span>
                  )}
                </td>
                <td className="py-2.5 pr-3 font-mono text-cyan-300">{(m.accuracy * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono">{(m.precision * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono">{(m.recall * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono font-semibold text-emerald-300">{(m.f1_score * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono">{m.roc_auc?.toFixed(4) ?? 'N/A'}</td>
                <td className="py-2.5 pr-3 font-mono text-amber-300">{(m.false_positive_rate * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono text-rose-300">{(m.attack_success_rate * 100).toFixed(2)}%</td>
                <td className="py-2.5 pr-3 font-mono text-emerald-400">{(m.defense_success_rate * 100).toFixed(2)}%</td>
                <td className="py-2.5 font-mono text-slate-400">{m.avg_latency_ms.toFixed(2)} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel rounded-xl p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4">
            ROC Curves (Held-Out Test Set)
          </h2>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={rocSeries}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="fpr" stroke="#94A3B8" fontSize={11} label={{ value: 'False Positive Rate', position: 'insideBottom', offset: -2, fill: '#94A3B8', fontSize: 11 }} />
                <YAxis stroke="#94A3B8" fontSize={11} domain={[0, 1]} />
                <Tooltip contentStyle={{ backgroundColor: '#0A1120', borderColor: '#1E293B', color: '#F1F5F9' }} />
                <Legend />
                {info.models.map((m, idx) => (
                  <Line
                    key={m.model_name}
                    type="monotone"
                    dataKey={m.model_name}
                    name={m.display_name}
                    stroke={LINE_COLORS[idx % LINE_COLORS.length]}
                    strokeWidth={2}
                    dot={false}
                    isAnimationActive={false}
                  />
                ))}
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {activeMetric && (
          <div className="glass-panel rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">Confusion Matrix</h2>
              <span className="text-xs font-mono text-cyan-300">{activeMetric.display_name}</span>
            </div>
            <div className="grid grid-cols-2 gap-3 text-center">
              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                <div className="text-[11px] text-slate-400">True Negative (Benign)</div>
                <div className="text-2xl font-bold font-mono text-emerald-300 mt-1">
                  {activeMetric.confusion_matrix.tn}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30">
                <div className="text-[11px] text-slate-400">False Positive</div>
                <div className="text-2xl font-bold font-mono text-amber-300 mt-1">
                  {activeMetric.confusion_matrix.fp}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30">
                <div className="text-[11px] text-slate-400">False Negative</div>
                <div className="text-2xl font-bold font-mono text-rose-300 mt-1">
                  {activeMetric.confusion_matrix.fn}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-cyan-500/10 border border-cyan-500/30">
                <div className="text-[11px] text-slate-400">True Positive (Attack)</div>
                <div className="text-2xl font-bold font-mono text-cyan-300 mt-1">
                  {activeMetric.confusion_matrix.tp}
                </div>
              </div>
            </div>
            <p className="text-xs text-slate-400">
              Click any model row in the table above to inspect its exact confusion matrix.
            </p>
          </div>
        )}
      </div>

      <div className="glass-panel rounded-xl p-5">
        <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4">
          Individual Detection Methods vs. Combined RiskEngine
        </h2>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={info.layer_comparison.map((l) => ({
                method: l.method,
                Accuracy: Number((l.accuracy * 100).toFixed(2)),
                F1: Number((l.f1_score * 100).toFixed(2)),
                DSR: Number((l.defense_success_rate * 100).toFixed(2)),
                FPR: Number((l.false_positive_rate * 100).toFixed(2)),
              }))}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis dataKey="method" stroke="#94A3B8" fontSize={11} />
              <YAxis stroke="#94A3B8" fontSize={11} domain={[0, 100]} />
              <Tooltip contentStyle={{ backgroundColor: '#0A1120', borderColor: '#1E293B', color: '#F1F5F9' }} />
              <Legend />
              <Bar dataKey="Accuracy" fill="#06B6D4" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              <Bar dataKey="F1" fill="#3B82F6" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              <Bar dataKey="DSR" fill="#10B981" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              <Bar dataKey="FPR" fill="#F43F5E" radius={[4, 4, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
