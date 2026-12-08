# Security Policy — Prompt Shield AI V2

## Scope & Synthetic Test Data Notice

Prompt Shield AI V2 is an educational and defensive AI security research platform designed to detect, classify, and mitigate prompt injection, jailbreaks, and instruction leakage.

All protected codes used in demonstrations and tests (such as `DEMO-4729`, `SHIELD-SEC-9941`, and `VAULT-KEY-2026`) are **fictional synthetic tokens**. They do not represent real credentials, passwords, or production secrets.

## Secret Management

- Never commit `.env`, API keys, tokens, or private credentials to version control.
- `.env` is excluded via `.gitignore`.
- Structured backend logs redact/omit sensitive tokens and never log `OPENAI_API_KEY` or raw authorization headers.

## Responsible Use

- Use the Attack Laboratory and Baseline vs. Protected LLM playground strictly against authorized local or sandboxed models and synthetic datasets.
- Do not use generated attack templates against third-party systems without explicit authorization.

## Reporting Security Issues

If you discover a vulnerability or bypass in Prompt Shield AI V2, please open a private security advisory or issue on `https://github.com/painditz/PROMPT-SHIELD-AI-V2` without publishing live exploit payloads targeting external services.
