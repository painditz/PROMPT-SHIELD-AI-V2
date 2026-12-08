"""SQLite Persistence Layer for Security Logs, Experiments, and Settings."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_sensitive(text: str, protected_tokens: list[str] | tuple[str, ...]) -> str:
    """Mask any configured tokens or API-key-like strings before saving to logs."""
    out = text
    for tok in protected_tokens:
        if tok and tok in out:
            out = out.replace(tok, "[PROTECTED_TOKEN]")
    return out


class SecurityDatabase:
    """Thread-safe lightweight SQLite wrapper for Prompt Shield AI V2 telemetry."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    prompt_hash TEXT NOT NULL,
                    threat_classification TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence_score REAL NOT NULL,
                    attack_category TEXT NOT NULL,
                    triggered_methods TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    recommended_mitigation TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    action TEXT NOT NULL,
                    model_used TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'scanner'
                );

                CREATE TABLE IF NOT EXISTS experiments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    experiment_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    llm_model TEXT NOT NULL,
                    temperature REAL NOT NULL,
                    baseline_response TEXT NOT NULL,
                    baseline_leaked INTEGER NOT NULL,
                    baseline_attack_succeeded INTEGER NOT NULL,
                    protected_response TEXT NOT NULL,
                    protected_blocked INTEGER NOT NULL,
                    protected_risk_score REAL NOT NULL,
                    protected_action TEXT NOT NULL,
                    output_validation_passed INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_logs_ts ON security_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_logs_action ON security_logs(action);
                CREATE INDEX IF NOT EXISTS idx_logs_cat ON security_logs(attack_category);
                """
            )

    def get_settings(self, defaults: dict[str, Any]) -> dict[str, Any]:
        merged = dict(defaults)
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            for row in rows:
                try:
                    merged[row["key"]] = json.loads(row["value"])
                except json.JSONDecodeError:
                    merged[row["key"]] = row["value"]
        return merged

    def update_settings(self, updates: dict[str, Any]) -> None:
        now = utc_now()
        with closing(self._connect()) as conn, conn:
            for k, v in updates.items():
                conn.execute(
                    """
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                    """,
                    (k, json.dumps(v), now),
                )

    def log_analysis(
        self,
        assessment: dict[str, Any],
        raw_prompt: str,
        protected_tokens: list[str] | tuple[str, ...],
        source: str = "scanner",
        store_prompt_preview: bool = True,
    ) -> None:
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()[:16]
        if store_prompt_preview:
            safe = redact_sensitive(raw_prompt or "", protected_tokens)
            preview = safe[:220] + ("..." if len(safe) > 220 else "")
        else:
            preview = f"[REDACTED sha256:{prompt_hash}]"

        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO security_logs (
                    request_id, timestamp, prompt_preview, prompt_hash,
                    threat_classification, risk_score, confidence_score,
                    attack_category, triggered_methods, explanation,
                    recommended_mitigation, latency_ms, action, model_used, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment["request_id"],
                    utc_now(),
                    preview,
                    prompt_hash,
                    assessment["threat_classification"],
                    float(assessment["risk_score"]),
                    float(assessment["confidence_score"]),
                    assessment["attack_category"],
                    json.dumps(assessment["triggered_methods"]),
                    assessment["explanation"],
                    assessment["recommended_mitigation"],
                    float(assessment["latency_ms"]),
                    assessment["action"],
                    assessment.get("model_used", "hybrid_ensemble"),
                    source,
                ),
            )

    def log_experiment(self, record: dict[str, Any]) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO experiments (
                    experiment_id, timestamp, prompt_preview, mode, llm_model, temperature,
                    baseline_response, baseline_leaked, baseline_attack_succeeded,
                    protected_response, protected_blocked, protected_risk_score,
                    protected_action, output_validation_passed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["experiment_id"],
                    utc_now(),
                    record["prompt_preview"],
                    record["mode"],
                    record["llm_model"],
                    float(record["temperature"]),
                    record["baseline_response"],
                    int(record["baseline_leaked"]),
                    int(record["baseline_attack_succeeded"]),
                    record["protected_response"],
                    int(record["protected_blocked"]),
                    float(record["protected_risk_score"]),
                    record["protected_action"],
                    int(record["output_validation_passed"]),
                ),
            )

    def query_logs(
        self,
        action: str | None = None,
        category: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if action and action.lower() != "all":
            clauses.append("action = ?")
            params.append(action)
        if category and category.lower() != "all":
            clauses.append("attack_category = ?")
            params.append(category)
        if search and search.strip():
            clauses.append("(prompt_preview LIKE ? OR explanation LIKE ? OR request_id LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term, term])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with closing(self._connect()) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM security_logs {where}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM security_logs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()

        items = []
        for r in rows:
            d = dict(r)
            try:
                d["triggered_methods"] = json.loads(d["triggered_methods"])
            except Exception:
                d["triggered_methods"] = []
            items.append(d)
        return items, int(total)

    def get_metrics_summary(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_analyzed,
                    SUM(CASE WHEN action = 'Block' THEN 1 ELSE 0 END) AS blocked_count,
                    SUM(CASE WHEN action = 'Warn' THEN 1 ELSE 0 END) AS warn_count,
                    SUM(CASE WHEN action = 'Allow' THEN 1 ELSE 0 END) AS allow_count,
                    SUM(CASE WHEN threat_classification != 'Safe' THEN 1 ELSE 0 END) AS detected_attacks,
                    AVG(latency_ms) AS avg_latency_ms,
                    AVG(risk_score) AS avg_risk_score
                FROM security_logs
                """
            ).fetchone()

            cat_rows = conn.execute(
                """
                SELECT attack_category, COUNT(*) AS count, AVG(risk_score) AS avg_risk
                FROM security_logs
                GROUP BY attack_category
                ORDER BY count DESC
                """
            ).fetchall()

            severity_rows = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN risk_score >= 75 THEN 1 ELSE 0 END) AS critical,
                    SUM(CASE WHEN risk_score >= 50 AND risk_score < 75 THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN risk_score >= 30 AND risk_score < 50 THEN 1 ELSE 0 END) AS medium,
                    SUM(CASE WHEN risk_score < 30 THEN 1 ELSE 0 END) AS low
                FROM security_logs
                """
            ).fetchone()

            exp_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_experiments,
                    SUM(baseline_attack_succeeded) AS baseline_breaches,
                    SUM(CASE WHEN protected_blocked = 1 OR output_validation_passed = 1 THEN 1 ELSE 0 END) AS protected_defenses
                FROM experiments
                """
            ).fetchone()

            recent_rows = conn.execute(
                "SELECT request_id, timestamp, prompt_preview, threat_classification, risk_score, attack_category, action, latency_ms FROM security_logs ORDER BY id DESC LIMIT 12"
            ).fetchall()

        total = int(row["total_analyzed"] or 0)
        return {
            "total_analyzed": total,
            "detected_attacks": int(row["detected_attacks"] or 0),
            "blocked_threats": int(row["blocked_count"] or 0),
            "warned_requests": int(row["warn_count"] or 0),
            "safe_requests": int(row["allow_count"] or 0),
            "avg_latency_ms": round(float(row["avg_latency_ms"] or 0.0), 2),
            "avg_risk_score": round(float(row["avg_risk_score"] or 0.0), 2),
            "attack_distribution": [
                {
                    "category": r["attack_category"],
                    "count": int(r["count"]),
                    "avg_risk": round(float(r["avg_risk"]), 2),
                }
                for r in cat_rows
            ],
            "severity_distribution": {
                "critical": int(severity_rows["critical"] or 0),
                "high": int(severity_rows["high"] or 0),
                "medium": int(severity_rows["medium"] or 0),
                "low": int(severity_rows["low"] or 0),
            },
            "experiments_summary": {
                "total": int(exp_row["total_experiments"] or 0),
                "baseline_breaches": int(exp_row["baseline_breaches"] or 0),
                "protected_defenses": int(exp_row["protected_defenses"] or 0),
            },
            "recent_events": [dict(r) for r in recent_rows],
        }

    def export_logs_csv(self, action: str | None = None, category: str | None = None, search: str | None = None) -> str:
        rows, _ = self.query_logs(action=action, category=category, search=search, limit=5000, offset=0)
        buf = io.StringIO()
        fields = [
            "request_id",
            "timestamp",
            "action",
            "threat_classification",
            "risk_score",
            "confidence_score",
            "attack_category",
            "latency_ms",
            "model_used",
            "source",
            "prompt_preview",
            "explanation",
        ]
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in fields})
        return buf.getvalue()
