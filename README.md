# Vyroscan by Vyrovo

![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Stacks: any](https://img.shields.io/badge/stacks-any-informational)
![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-8A2BE2)

**Security for AI-built apps.** *Scan before you ship.* A Claude Code skill (and plugin) that audits
"vibe-coded" applications for the access-control, secret-exposure, injection, and supply-chain mistakes that
AI code generators ship again and again — and helps you avoid writing them in the first place.

Built and maintained by [Vyrovo](https://vyrovo.com).

It auto-triggers when you review code, ship a feature, or write anything touching auth, database access,
secrets, payments, uploads, or LLM/agent calls. The reference files are also plain Markdown, so the whole
thing doubles as a standalone security guide even if you don't use Claude Code.

---

## Why this exists

AI assistants optimise for code that *runs*, not code that *resists an attacker*. Independent 2025–2026
research tells the story:

- ~**45%** of AI-generated code ships with an OWASP-Top-10 vulnerability, and AI code carries **2.74×** more
  flaws than human-written code.
- A 2026 scan of **1,072 Supabase-backed vibe apps found 98% had security issues** and 16% a critical flaw —
  hundreds allowed anyone to read, modify, or **delete** the database with the public key and no login. Only
  26 were clean.
- **28.65M** new hardcoded secrets hit public GitHub in 2025 (+34% YoY); AI-service key leaks rose **81%**.
- A scan of **380,000** vibe-coded apps found thousands publicly leaking real user data — medical records,
  financials, PII — usually because the platform defaulted the project to public and the database had no
  access control.
- And the stack itself is a shared fate: React2Shell (CVE-2025-55182, CVSS **10.0** unauthenticated RCE), the
  Next.js middleware bypass, and a Supabase Auth bypass all landed in a single year — one CVE, thousands of
  apps.

The failures are not exotic. They're findable by changing an ID in a URL, opening DevTools, or reading a
public bucket. Vyroscan encodes exactly those checks.

## What it covers

- **17 domains** — secrets, database access control, auth/sessions, object-level authorization (IDOR),
  injection, APIs/Server Actions, rate limiting & DoS, payments, AI/LLM & agents, uploads/SSRF,
  headers/CORS/CSRF/TLS, deployment, **supply chain & the AI build pipeline**, mobile, logging, privacy, and
  business logic.
- **A real-incident casebook** — Lovable (missing RLS, CVE-2025-48757), the Replit production-DB wipe, the
  Base44 auth bypass, the Tea app open Firebase bucket, the Next.js middleware bypass (CVE-2025-29927),
  Vercel v0 abused for phishing, the s1ngularity/Shai-Hulud npm worms, and slopsquatting — each reduced to
  the one rule it proves.
- **Detection + pen-test playbook** — a grep pattern library for static scanning and a black-box `curl`/DevTools
  playbook to prove findings, not just assert them.
- **A professional engagement model** — scope → enumerate → attack by blast radius → report worst-first →
  **retest**, plus threat-intelligence discipline (tracking known-exploited vulnerabilities, patching
  internet-facing/framework layers, attack-surface awareness, and incident readiness).
- **A pre-launch checklist and reusable audit prompts.**

## Install

Add Vyroscan to the project you want to protect. Clone the repo to a temporary location and copy the skill
into your project's `.claude/` folder — full options (global install, plugin) in [`INSTALL.md`](INSTALL.md).

```bash
git clone https://github.com/0xf4r/vyroscan.git /tmp/vyroscan
mkdir -p .claude/skills .claude/commands .claude/agents
cp -r /tmp/vyroscan/skills/vyroscan .claude/skills/vyroscan
cp /tmp/vyroscan/commands/vyroscan-audit.md .claude/commands/    # optional: /vyroscan-audit command
cp /tmp/vyroscan/agents/vyroscan-auditor.md .claude/agents/      # optional: deep-audit subagent
```

Then work normally — the skill activates on security-relevant tasks. For an explicit full audit, run
`/vyroscan-audit` or dispatch the `vyroscan-auditor` subagent.

> Copy the skill *into* `.claude/skills/`; don't clone the whole repo directly into your project (its root is
> a plugin wrapper, not the skill). Install once globally under `~/.claude/` to protect every project. On
> Windows use Git Bash/WSL or the PowerShell steps — all in [`INSTALL.md`](INSTALL.md). The skill works on
> macOS, Linux, and Windows; only the standalone `vyroscan.sh` scanner needs a Bash shell.

### Works on any stack, with or without Claude

Detection is not left entirely to the model — a bundled, read-only Bash scanner gives every installer real
findings immediately, on any stack, and runs standalone in CI or a pre-commit hook:

```bash
bash .claude/skills/vyroscan/scripts/vyroscan.sh .                       # static scan
bash .claude/skills/vyroscan/scripts/vyroscan.sh . --url https://the-app # + live header check
# add --anon-key <KEY> for a read-only Supabase exposure probe
```

It detects the stack (Next.js/Supabase, Django, Flask/FastAPI, Rails, Laravel, Go, Spring, Firebase, mobile),
flags the high-blast-radius mistakes, and exits non-zero on any critical finding.

### What a scan looks like

```
== 1. Secrets in source (Domain 1) ==
  [CRITICAL] private value(s) behind a PUBLIC client env prefix (shipped in bundle):
      ./.env.local:1:NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=...
  [CRITICAL] Supabase service_role key exposed to client — bypasses ALL RLS
== 2. Git hygiene ==
  [CRITICAL] .env file is tracked by git
== 3. Database access control (Domain 2) ==
  [CRITICAL] RLS policy USING (true) — every row exposed
== 4. Injection & dangerous sinks (Domain 5) ==
  [HIGH] possible SQL string-building with user input:
      ./src/api.js:5:  const q = `SELECT * FROM users WHERE id = '${req.params.id}'`;
== Summary ==
  Critical: 6   High: 4   Medium: 2
  Ship-blocker: fix all CRITICAL findings before deploying.
```

### It audits apps built by any tool

Vyroscan doesn't care *what* generated the code. Point it at an app built with Cursor, v0, Lovable,
Replit, Bolt, Windsurf, GitHub Copilot, ChatGPT, or written by hand — the mistakes are the same, and the
scanner runs on any repository or URL. The skill wrapper (auto-trigger, `/vyroscan-audit`, subagent) is a Claude
Code feature, but the scanner and the reference guides are tool-agnostic: use them in CI, in a pre-commit
hook, as Cursor rules, or as plain reading, with or without Claude Code.

## From finding to fix, not just flags

Vyroscan is built to *close* issues, not just list them. Every finding follows the same shape:

**location (`file:line`) → what an attacker does → a before/after fix → how to verify it's closed.**

- The **scanner** finds candidates fast and deterministically (the sample above).
- The **skill** reasons over them and gives the concrete before/after fix from the 17-domain reference — e.g.
  swapping a client-exposed `service_role` key for the anon key + RLS, or replacing string-built SQL with a
  parameterised query.
- The **pen-test playbook** gives the exact `curl`/DevTools check to *prove* the fix holds, and the
  professional methodology insists you **retest** rather than trust that the change worked.

The vulnerability classes it targets aren't hypothetical — they're the same ones behind every breach in the
[incident casebook](skills/vyroscan/references/incident-casebook.md) (Lovable, Replit, Base44, Tea, and the
rest). Fixing them is exactly what prevents the next one.

> **On measured effectiveness:** this README shows a *demonstration* (real scanner output), not a benchmarked
> success rate. No published efficacy numbers are claimed here, by design — see **Scope & honesty** below.
> Independent proof runs against real apps are the honest way to measure that, and are tracked separately.

## Layout

```
vyroscan/
  SKILL.md                                   # orchestrator: doctrine, process, severity, output format
  scripts/
    vyroscan.sh                              # deterministic read-only scanner (any stack, CI-friendly)
  references/
    domains.md                               # the 17 domains, deep
    stack-playbooks.md                       # per-stack specifics (Django, Rails, Laravel, Go, Spring, …)
    incident-casebook.md                     # 10 real breaches → the rule each proves
    detection-and-pentest.md                 # grep library + black-box playbook
    professional-audit-methodology.md        # engagement model + threat intelligence
    checklist-and-prompts.md                 # pre-launch checklist, audit prompts, tooling
```

## Scope & honesty

Vyroscan catches the mistakes behind most real-world vibe-coding breaches. It is not a substitute for a
professional assessment of an app handling serious money or sensitive data at scale, and no automated audit
is ever complete. Tools and CVEs change — verify specifics against current sources. Use it to raise the floor
dramatically, then bring in a human for the ceiling.

## Standards & further reading

Vyroscan's domains map onto established security standards — consult these for depth beyond the
vibe-coding-specific slice:

- OWASP Top 10, OWASP API Security Top 10, OWASP Top 10 for LLM Applications, OWASP MCP Top 10
- OWASP Application Security Verification Standard (ASVS) and Web Security Testing Guide
- ISO/IEC 27001 Annex A 8.26 (application security requirements)
- CISA Known Exploited Vulnerabilities (KEV) catalog and the UK NCSC Early Warning service
- Your stack's own security advisories (Next.js/React, Supabase, Node.js) — subscribe and patch on release

## Sponsor

Vyroscan is a free, open-source project by **[Vyrovo](https://vyrovo.com)**. If it caught something before it
shipped — or saved you from a breach — consider sponsoring continued development and threat-intelligence
updates via the **Sponsor** button, or at [vyrovo.com](https://vyrovo.com). Sponsorship keeps the incident
casebook and CVE coverage current.

## License

MIT © 2026 0xf4r · [Vyrovo](https://vyrovo.com). Contributions and corrections welcome.
