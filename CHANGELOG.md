# Changelog

## 1.0.0 — initial release

The first public release of Vyroscan by Vyrovo — security for AI-built ("vibe-coded") apps.

- **`SKILL.md`** — auto-triggering orchestrator: core doctrine, blast-radius audit process, severity model,
  17-domain map, and output format.
- **`scripts/vyroscan.sh`** — a deterministic, read-only, cross-stack scanner (secrets, public-prefix leaks,
  dangerous RLS policies, injection sinks, weak crypto, wildcard CORS, agent-flag and git hygiene), with an
  optional live security-header check and read-only Supabase exposure probe. Detects the stack and exits
  non-zero on any critical finding (CI-friendly).
- **17-domain reference** (`references/domains.md`) plus **per-stack playbooks** (`stack-playbooks.md`) for
  Next.js/Supabase, Django, Flask/FastAPI, Rails, Laravel, Go, Spring, Firebase, and mobile.
- **Incident casebook** (`incident-casebook.md`) — ten real 2025–2026 breaches, each reduced to the rule it
  proves.
- **Detection + black-box pen-test playbook** (`detection-and-pentest.md`) — grep patterns and `curl`/DevTools
  tests, including the Supabase read/modify/delete probe.
- **Professional engagement methodology** (`professional-audit-methodology.md`) — scope → enumerate → attack
  → report → retest, plus threat-intelligence discipline (known-exploited-vulnerability tracking, framework
  and runtime patching, attack-surface awareness, incident readiness).
- **Pre-launch checklist, reusable audit prompts, and tooling** (`checklist-and-prompts.md`).
- **`/vyroscan-audit`** command and **`vyroscan-auditor`** subagent as full-audit entry points.
