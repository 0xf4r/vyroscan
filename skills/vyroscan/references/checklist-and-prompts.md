# Pre-launch checklist, audit prompts & tooling

## Consolidated pre-launch checklist

**Secrets & config**
- [ ] No secret literals in source; all in env vars; app fails fast if a critical var is missing
- [ ] No private value behind `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`/`EXPO_PUBLIC_`
- [ ] `.env*` gitignored; `.env.example` placeholders only; history scanned (gitleaks); leaked keys rotated
- [ ] Prod / preview / dev use separate keys; no live keys in preview; **project not public-by-default**

**Data & access**
- [ ] RLS / security rules on **every** table, scoped to the owner (no `USING (true)`), with `WITH CHECK`
- [ ] Sensitive columns (`is_admin`, `credits`, `plan`) not user-writable; storage buckets scoped
- [ ] Every endpoint: input validation → auth → ownership check (GET *and* writes); no mass assignment

**Auth**
- [ ] Maintained provider or reviewed custom auth; passwords bcrypt/scrypt/Argon2
- [ ] JWT verified (not decoded), `alg:none` rejected, sessions expire; tokens in `HttpOnly` cookies
- [ ] Generic, timing-safe auth errors; OAuth auto-linking can't bypass password/MFA
- [ ] Password-reset tokens random, single-use, short-lived, rate-limited

**Abuse & limits**
- [ ] Rate limiting on auth, AI, email/SMS, expensive endpoints (per-IP + per-user, not spoofable/resettable)
- [ ] Hard spending caps + billing alerts + per-user quotas; input-size + body-size caps; no ReDoS regex

**Injection & rendering**
- [ ] Parameterised queries; no raw-unsafe ORM calls; no template/command injection
- [ ] Output escaped; raw HTML sanitised; strong (ideally nonce-based) CSP

**Payments / uploads / SSRF**
- [ ] Server-side price lookup; webhook signatures verified on raw body; idempotent; status checked per request
- [ ] File type by magic bytes, size capped, renamed, off-origin; user-URL fetches block private ranges

**Transport / headers / CORS / CSRF / deploy**
- [ ] HTTPS + HSTS; five security headers set globally; CORS explicit allowlist; CSRF on cookie sessions
- [ ] Debug off; source maps off/restricted; `.git` not web-served; test/seed endpoints removed; CDN/WAF up
- [ ] Generic client errors + server-only detail

**Supply chain / AI pipeline**
- [ ] Every package verified real (no slopsquat); versions pinned; lockfiles committed; audit clean
- [ ] Framework/runtime/auth-library versions recorded and current; on the security-advisory feed for each
      (Next.js/React, Supabase, Node); no open KEV entry for anything you run
- [ ] No agent/CLI run with `--dangerously-skip-permissions`/`--yolo`; approval gates on destructive actions

**Ops & legal**
- [ ] Error tracking + uptime monitoring live; no secrets/PII in logs; audit log for sensitive actions
- [ ] Privacy Policy + ToS; cookie consent; GDPR/CCPA handled; account-deletion flow; backups tested
- [ ] Vulnerability-disclosure path (`/.well-known/security.txt`); written incident-response plan

---

## Reusable audit prompts

Paste into an AI coding assistant one at a time, in order. Each ends by asking for a summary so you verify
rather than trust. Customise bracketed text.

**1 — Secret sweep.** "Do a full secret-safety pass across the whole codebase. Find every API key, token,
password, and connection string and confirm none are literals. Confirm no private/service/secret value sits
behind a client env prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`); that `.env` is gitignored
and `.env.example` holds only placeholders; that logs and API responses emit no secrets; and warn me to
rotate anything ever committed. Summarise each secret, where it was, and where you moved it."

**2 — Access-control audit.** "Enable/confirm RLS or security rules on every table, each scoped to the row
owner (no `USING (true)`, no 'any authenticated user'), with `WITH CHECK` on writes. Then enumerate every API
route and Server Action and confirm each does input validation → authentication → ownership check on reads
and writes. List every endpoint and whether it's protected."

**3 — Pre-deploy production audit.** "This app is about to deploy. Verify and fix: every critical env var
required at boot; debug off; test/seed endpoints and hardcoded test creds removed; client errors carry no
stack traces; the five security headers set globally; auth/AI/email endpoints rate-limited; CORS an explicit
allowlist not `*`; `.git` and source maps not publicly reachable; and the project isn't public-by-default.
List each check, pass/fail, and the fix."

**4 — Critical-path deep audit.** "This app has [payments / custom auth / file uploads / an LLM feature].
Audit those paths: server-side price lookup + verified webhook signatures; auth + ownership on every
protected route (no IDOR); random single-use short-lived reset tokens; parameterised queries; output
sanitisation; safe uploads (magic-byte type, size cap, off-origin); and for the LLM feature, server-side key,
prompt-injection separation, untrusted-output handling, and per-user usage caps. For each issue: what it is,
where, how it's exploited, and the exact fix."

**5 — Attacker's-perspective review.** "Think like an attacker. Probe: reading another user's data by
changing an ID; endpoints that work without a valid token; privilege escalation via guessed admin URLs or an
editable role claim; abuse of unlimited signup/AI/upload/promo flows; injecting JS/SQL into every input;
exposed internals (`.env`, `.git`, Swagger, health/debug endpoints); and business-logic abuse (negative
amounts, stacked discounts, restarted trials, self-referral). For each: what an attacker does, the impact,
and the fix — data theft and unauthorized access first."

---

## Tooling appendix

- **Secret scanning:** gitleaks, GitGuardian, trufflehog
- **Dependency / SCA:** `npm audit`, `pip-audit`, `govulncheck`, `bundle audit`, `cargo audit`, Snyk, Dependabot, Renovate
- **SAST / linting:** Semgrep, SonarQube, `eslint-plugin-security`, Bandit, CodeQL
- **DAST / scanning:** OWASP ZAP, Burp Suite, Nikto
- **Header / TLS posture:** securityheaders.com, Mozilla Observatory, SSL Labs
- **IaC / container:** Checkov, tfsec, Trivy
- **Auth providers:** Clerk, Auth0, Auth.js, Supabase Auth, Firebase Auth, Lucia, Keycloak
- **Rate limiting:** Upstash Ratelimit, `rate-limiter-flexible`, gateway/edge limits
- **Monitoring:** Sentry, Datadog, uptime + alerting
- **Reference frameworks:** OWASP Top 10, OWASP ASVS, OWASP Web Security Testing Guide + Testing Checklist,
  OWASP API Security Top 10, OWASP Top 10 for LLM Applications, OWASP MCP Top 10, OWASP Cheat Sheet Series,
  ISO/IEC 27001 Annex A 8.26 (application security requirements) for compliance-bound apps
- **Vulnerability intelligence:** CISA Known Exploited Vulnerabilities (KEV) catalog, UK NCSC Early Warning,
  and the security advisory feeds for your exact stack (Next.js/React, Supabase, Node.js) — patch on release
