---
name: vyroscan
description: >-
  Security auditor and secure-by-default coding guide for AI-built ("vibe-coded") apps. Use whenever the user
  asks to review, audit, harden, or ship code — or writes code that touches auth, sessions, database access,
  API keys, secrets, payments, file uploads, LLM/agent calls, or user data — even if they don't say
  "security". Also trigger on "is this safe", "can this be hacked", "check my app", "audit this",
  "pre-launch review", "vibe coding security". Catches the exact mistakes AI code generators repeatedly make.
license: MIT
metadata:
  author: 0xf4r
  version: "1.0.0"
---

# Vyroscan — security for AI-built applications

AI coding assistants optimise for code that *runs*, not code that *resists an attacker*. They ship a working
login, a working checkout, a working upload — and silently skip the access checks, limits, and validation
that never appear in a happy-path demo. The result is a small, predictable family of holes that recur in
almost every AI-generated project, and they are being exploited at scale: independent scans of vibe-coded
apps in 2025–2026 found roughly **45% of AI-generated code carrying an OWASP-Top-10 flaw**, **98% of 1,072
Supabase-backed apps with security issues** (many allowing unauthenticated read/modify/delete of the whole
database), hundreds of thousands of these apps publicly exposed, and thousands actively leaking real user
data — on top of shared-stack framework CVEs (React2Shell RCE, the Next.js middleware bypass, a Supabase Auth
bypass) that breach apps regardless of their own code quality.

This skill exists to catch those holes before they ship, and to avoid writing them in the first place.

---

## Core doctrine

Two sentences prevent most breaches. Everything in this skill is an application of them.

1. **The client is hostile.** Every price, user ID, role, quota, subscription flag, and rate-limit counter
   must be enforced on the server. If a value lives only in the browser, the mobile bundle, the URL, or the
   request body, assume the attacker sets it to anything they like.
2. **If the browser can read it, the user has it.** `.gitignore` stops you *committing* a secret; it does
   nothing once that secret is shipped into client code. Those are two different problems.

A third rule specific to vibe-coding platforms:

3. **Public-by-default is a vulnerability.** Lovable, Base44, Replit, Netlify and similar often make new
   projects publicly reachable by default, and non-developer builders don't always change it. Confirm the
   project's visibility/sharing setting *first* — the fastest breach is an app that was never meant to be
   online.

---

## How to run an audit

**Detect the stack first.** Identify the language, framework, database, auth method, and hosting platform
before anything else — the doctrine is universal but the idioms differ. For non-JavaScript stacks
(Django/Flask, Rails, Laravel, Go, Spring, Firebase, Flutter/mobile) load `references/stack-playbooks.md` for
that stack's specific mistakes and patterns.

**Run the deterministic pre-scan.** Before reasoning line-by-line, run the bundled scanner for a fast,
model-independent first pass — it flags hardcoded secrets, public-prefix leaks, dangerous RLS policies,
injection sinks, weak crypto, wildcard CORS, and more, and (optionally) probes a live Supabase/URL:

```bash
bash scripts/vyroscan.sh <path>                          # static scan, any stack
bash scripts/vyroscan.sh <path> --url https://the-app    # + live security-header check
bash scripts/vyroscan.sh <path> --url https://the-app --anon-key <ANON>   # + read-only Supabase exposure probe
```

It's read-only and exits non-zero on any critical finding (CI-friendly). Treat its output as *candidates* —
confirm each in the code, then reason about what it can't grep (logic flaws, missing authorization).

Then work by **blast radius, not by file order.** Run the critical set first — it catches the most damage for
the least effort, and it's what a real attacker tries within the first five minutes:

1. **Secrets** — anything sensitive in the client bundle, in git history, or behind a public env prefix.
2. **Database access control** — RLS / security rules missing or scoped to "any logged-in user".
3. **Authentication** — routes and actions that don't actually verify a session server-side.
4. **Object-level authorization (IDOR)** — changing an ID in a request returns someone else's data.
5. **Injection** — SQL / NoSQL / command / template / XSS from unvalidated input.

Then sweep the remaining domains that apply to the stack. **Skip any technology the app doesn't use.**

For each step, load the matching reference file only when the codebase uses that pattern:

- `references/domains.md` — deep, actionable guidance for all 17 domains (the reference body).
- `references/stack-playbooks.md` — per-stack specifics for Django, Flask/FastAPI, Rails, Laravel, Go,
  Spring, Firebase, and mobile. Load the section matching the detected stack.
- `scripts/vyroscan.sh` — the deterministic pre-scan described above.
- `references/incident-casebook.md` — real breaches, each reduced to the one rule it proves. Cite these to
  make a finding concrete ("this is exactly how Lovable leaked 170+ apps").
- `references/detection-and-pentest.md` — grep pattern library for static detection, plus a black-box
  `curl`/DevTools playbook to confirm findings dynamically.
- `references/checklist-and-prompts.md` — the consolidated pre-launch checklist, reusable audit prompts, and
  a tooling appendix.
- `references/professional-audit-methodology.md` — how a professional firm runs an engagement (scope →
  enumerate → attack → report → **retest**), plus threat-intelligence discipline (known-exploited-vulnerability
  tracking, patching internet-facing/framework layers, attack-surface awareness, disclosure & incident
  readiness). Load this for a full/deep audit or a pre-launch sign-off.

When *generating* code (not just reviewing), consult the relevant domain proactively — prevention beats
detection. When *reviewing*, load only the domains the diff touches.

---

## The 17 domains (rapid map)

Load `references/domains.md` for depth. This map is enough to know what to look for.

| # | Domain | The one thing AI gets wrong |
|---|--------|------------------------------|
| 1 | Secrets & keys | Private key behind `NEXT_PUBLIC_`/`VITE_`/`EXPO_PUBLIC_`, or hardcoded in source/history |
| 2 | Database access control | RLS/rules off, or scoped to `USING (true)` / "any authenticated user" |
| 3 | Authentication & sessions | Trusts one middleware layer; `jwt.decode` without verify; tokens in `localStorage` |
| 4 | Authorization (IDOR) | Authenticates the user but never checks they *own* the resource |
| 5 | Injection & input | String-interpolated SQL; unvalidated body into ORM/query; template injection |
| 6 | APIs & Server Actions | Treats a public POST endpoint as if only the UI can call it |
| 7 | Rate limiting & DoS | No limit on login/AI/email; resettable or IP-spoofable counters; ReDoS |
| 8 | Payments & billing | Trusts a client-submitted price; webhook signature unverified |
| 9 | AI / LLM & agents | Model key client-side; prompt injection; model output treated as trusted; over-privileged tools |
| 10 | Uploads & SSRF | File type by extension; user-supplied URL fetched without blocking internal ranges |
| 11 | Headers, CORS, CSRF, TLS | `Access-Control-Allow-Origin: *` with credentials; no CSRF on cookie sessions |
| 12 | Deployment & config | Debug on; source maps public; `.git` reachable; prod keys in preview |
| 13 | Supply chain & AI build pipeline | Hallucinated/typosquatted packages; unpinned deps; over-permissioned agents/MCP; unpatched framework/runtime CVEs on the shared stack |
| 14 | Mobile | Secrets in the JS bundle; tokens in AsyncStorage; boolean-only biometrics |
| 15 | Logging & monitoring | Secrets/PII in logs; stack traces returned to the client; no alerting |
| 16 | Privacy & compliance | No deletion path; PII to third parties; missing policy/consent |
| 17 | Business logic | Negative amounts, stacked discounts, restarted trials, self-referral — passes every unit test |

---

## Severity model

| Severity | Meaning | Examples |
|----------|---------|----------|
| **Critical** | Full compromise, mass data theft, or unbounded financial loss, trivially | Service-role key in bundle, RLS off, auth bypass, SQLi, $0 checkout |
| **High** | One account or one user's data, or bounded loss | IDOR, no login rate limit, unverified webhook, open Firebase bucket |
| **Medium** | Needs chaining or specific conditions | Open redirect, verbose errors, weak CSP, missing security header |
| **Low** | Defence-in-depth / hardening | Header already backstopped by TLS; minor info leak |

---

## Output format

Report findings **worst-first**. For each finding:

1. **Location** — `file:line` (or the endpoint / config key).
2. **Name + severity** — e.g. "Broken object-level authorization (IDOR) — High".
3. **Impact** — what an attacker concretely *does*, in plain terms ("read every user's orders by
   incrementing the `id` in `/api/orders/:id`"), not an abstract risk label.
4. **Fix** — a minimal before/after. Change only what the vulnerability requires.

Put anything **Critical at the very top** of the response — never bury it in a long list. End with a
prioritised summary and a short "verify with" line pointing at the relevant test in
`references/detection-and-pentest.md`.

Report only genuine security issues. Don't nitpick style. If the app doesn't use a technology, say so and
skip it rather than inventing findings.
