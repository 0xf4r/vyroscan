# The 17 domains — deep reference

Actionable guidance for each domain. Load the sections relevant to the diff or the app; skip technologies the
app doesn't use. Examples span TypeScript/Node, Python, SQL, and mobile so the rule transfers to any stack.

**Field notes** marked *(field note)* are lessons from production audits of real apps — treat them as
gotchas that cost someone real time.

---

## 1. Secrets & keys

AI hardcodes keys, gives private keys a public prefix, forgets `.gitignore`, and leaves real values in
`.env.example`. Public-GitHub secret leaks hit ~28.65M in 2025 (+34% YoY), and AI-service key leaks rose 81%
— this is the single most industrialised failure mode.

**Rules.**
- No secret is ever a literal in source — not in config, utilities, comments, tests, or seed scripts.
  Connection strings with embedded passwords count (`postgres://user:pass@host`).
- **Public env prefixes inline the value into the shipped bundle at build time.** Anything prefixed
  `NEXT_PUBLIC_` (Next.js), `VITE_` (Vite), `EXPO_PUBLIC_` (Expo), or `REACT_APP_` (CRA) is public forever.
- **Client-safe:** Stripe publishable key, Supabase anon key *with RLS enforced*, Firebase client config,
  public analytics IDs. **Never client-side:** Supabase `service_role`, Stripe secret key, DB connection
  strings, any third-party API secret, JWT signing secrets, OAuth client secrets.
- The frontend must not call a paid/privileged vendor API directly — proxy it through your server (see
  casebook #9). This also buys you rate limiting, caching, and logging.
- **Git history is permanent.** `git log --all --full-history -- .env`. If a secret was ever committed,
  rotate it first (assume compromised — most leaked keys stay valid for years), then purge with `git
  filter-repo` / BFG and force-push.
- Least privilege per integration: scope each key/OAuth grant to the minimum. A read-only integration
  shouldn't hold write; a notifier shouldn't reach the database.
- `.gitignore` must cover `.env`, `.env.*`, `*.pem`, `*.key`, `credentials.json`, `service-account*.json`
  **before the first commit**; `.env.example` holds placeholders only.

*(field note)* The only secret a well-architected Supabase+Resend app actually needs server-side can be a
single provider key — if you find many "secrets" in an app, most are usually values that belong client-side
or shouldn't exist. Fewer secrets = smaller attack surface.

---

## 2. Database access control

The #1 source of critical vulnerabilities in vibe-coded apps, and the root cause of the largest real breaches
(casebook #1, #4). AI generates schemas with no access control and connects the browser straight to the DB.

### Supabase / Postgres RLS

- **RLS is OFF by default** on tables made via SQL editor or migrations. Without it, the public anon key
  reads and writes every row. Enforce it in every migration:

  ```sql
  DO $$ DECLARE r RECORD;
  BEGIN
    FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
      EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', r.tablename);
    END LOOP;
  END $$;
  ```

- **Never `USING (true)` or `USING (auth.uid() IS NOT NULL)`** on SELECT/UPDATE/DELETE — both let any
  logged-in user touch every row. Scope to the owner, and always add `WITH CHECK` on writes so a user can't
  reassign a row to (or away from) themselves:

  ```sql
  CREATE POLICY own_rows ON tasks FOR UPDATE TO authenticated
    USING ((SELECT auth.uid()) = user_id)
    WITH CHECK ((SELECT auth.uid()) = user_id);
  ```

  *(field note)* Wrap `auth.uid()` in a `(SELECT …)` subquery as shown — Postgres caches it per statement
  instead of re-evaluating per row, which turns an unusably slow policy on a large table into a fast one.
  Same correctness, very different performance.

- **Sensitive columns on user-writable tables are privilege-escalation vectors.** If users can UPDATE their
  own `profiles` row, they can set `is_admin = true` or `credits = 99999`. Revoke column UPDATE and grant
  back only the safe ones, or move the field to a table PostgREST doesn't expose.
- Junction tables, audit logs, and **storage buckets** each need their own policies — scope uploads to the
  user's own UID folder.
- `SECURITY DEFINER` functions bypass RLS: keep them in a `private` schema, `SET search_path = ''`, validate
  inputs inside.

*(field note)* Cascade deletes executed through the RLS-enforcing client can be pathologically slow under
heavy policies; an admin-only hard delete is legitimately faster and safer through a service-role path that
bypasses RLS **on the server only**. Don't confuse "service-role on the server for an admin action" (fine)
with "service-role in the client" (critical).

**Why this is the dominant risk on the vibe-coded web.** Supabase is the default backend for most AI builders
(Lovable, v0, Replit, Windsurf), so its one recurring mistake — RLS off or mis-scoped — is now the single
most common critical flaw at scale. A 2026 scan of 1,072 Supabase-backed vibe apps found **98% had security
issues and 16% a critical flaw**: 172 let anyone **delete** rows with the public anon key and no auth, another
172 allowed unauthenticated **PATCH**, and 39 exposed whole tables to anyone holding the (public) anon key —
only 26 of 1,072 were clean. Independent testers report the most frequent critical finding, over months, is a
policy that exposes every row to any authenticated user. The anon key is *meant* to be public; it is safe
**only** behind correct RLS. So: "Supabase in use" ⇒ audit RLS on every table first (use the Supabase probe
in `detection-and-pentest.md`). And **patch Supabase Auth itself** — CVE-2026-31813 (fixed in Auth/gotrue
2.185.0) let an attacker mint a session for any user via a crafted OIDC ID token when the Apple or Azure
providers were enabled.

### Firebase rules

- Never ship `allow read, write: if true;` or `if request.auth != null;` — the second still exposes
  everything to any logged-in user. Check ownership: `if request.auth.uid == userId`.
- **Subcollections are NOT covered by parent rules** — each needs explicit rules (AI misses this constantly).
- Restrict writable fields with `diff().affectedKeys().hasOnly([...])`; validate types/sizes; prefer custom
  claims (`request.auth.token.role`) over reading a role doc. Storage rules must validate `contentType`,
  `size`, and path ownership (casebook #4).

### NoSQL / operator injection

A login that accepts a raw JSON body lets an attacker send `{"$gt": ""}` as the password to match any record.
Enforce a strict schema so every field is a plain string; sanitise operators.

### Convex

Every public `query`/`mutation` calls `ctx.auth.getUserIdentity()` and verifies the user **owns** the
resource. Internal-only functions use `internalQuery`/`internalMutation`.

---

## 3. Authentication & sessions

AI hand-rolls auth, reads tokens without verifying, trusts one layer, and stores tokens where scripts can
read them.

- **Prefer a maintained provider** (Clerk, Auth0, Auth.js, Supabase Auth, Firebase Auth, Lucia). If none
  appear in deps but you see `jwt.sign` / `session[...] =` / `createHash('md5'|'sha1')`, review the custom
  auth closely.
- **Hash passwords with bcrypt, scrypt, or Argon2 only** — never MD5/SHA-1/bare SHA-256. Cap length before
  hashing (see Domain 7). Never store/log/return plaintext.
- **JWT: verify, never just decode.** `jwt.decode` reads the payload without checking the signature — forge
  anything. Use `jwt.verify` with a pinned algorithm, reject `"alg":"none"`, and validate issuer, audience,
  and expiry:

  ```ts
  const claims = jwt.verify(token, secret, { algorithms: ['HS256'], issuer: 'app' });
  ```

- **One layer is not enough (casebook #5).** Edge/middleware auth can be bypassed. Re-verify auth inside
  every route handler, Server Action, and data-access function.
- **Store tokens in `HttpOnly; Secure; SameSite=Lax` cookies, not `localStorage`** — one XSS drains every
  token in `localStorage`. Set an expiry on every session.

*(field note) — OAuth auto-linking is a silent MFA/password bypass.* Some auth stacks automatically link a
new social login to an existing account with the same email, with no off-switch in config. That means anyone
who controls a matching Google/GitHub email can sign in and skip the victim's password and MFA entirely.
Close it in the callback: only link a social identity to an account that was *created* with that provider,
and require the same MFA/state checks as password login. This was a real, exploitable bypass with no
configuration toggle — it had to be fixed in callback code.

*(field note) — anti-enumeration.* Every sign-in / reset / signup failure should return **one generic
message** and behave identically (same status, similar timing) whether or not the account exists. One
`?error=signin` message for all failure modes. Distinct messages or timings let an attacker enumerate which
emails are registered.

**Email confirmation gotcha:** for token-based email flows (magic link / confirmation), prefer the
server-verifiable `token_hash` + `/auth/confirm` pattern over relying on a client-side PKCE
`ConfirmationURL`; the former verifies server-side and is less fragile across clients.

---

## 4. Authorization & access control (IDOR)

Authentication proves *who*; authorization proves you may touch *this thing*. AI does the first, skips the
second. Broken object-level authorization is the #1 API risk (OWASP API1:2023) and appears in ~40% of API
attacks (casebook #3).

**IDOR:** an endpoint takes a resource ID from the client and returns/edits it without checking ownership.
Fix by scoping the query to the current user — on **GET, POST, PUT, PATCH, and DELETE** (reads leak, writes
destroy):

```python
# BAD — any user reads any invoice by guessing an id
row = db.invoices.get(request.args["id"])
# GOOD — the ownership check IS the query
row = db.invoices.find_one(id=request.args["id"], owner_id=current_user.id)
if not row: abort(404)
```

**Privilege escalation:** role checks run server-side, not by hiding a UI button. Guessable admin URLs, a
user-editable `role` field, or a `role` claim baked into a token at issue time are all bypasses. Trust a
server-read role or a signed/immutable claim.

**Mass assignment:** never spread a request body into a write — the attacker adds `isAdmin: true`. Allowlist
fields after schema validation.

**Data leakage:** don't hand whole DB objects to the client (they carry hashed passwords, internal IDs, admin
flags). Select only needed fields; mark server-only data modules so they can't be pulled into client bundles.

---

## 5. Injection & input

**Golden rule:** validate all external input at the boundary with a **runtime** schema validator (Zod, Yup,
Joi, Pydantic). TypeScript types are compile-time only — zero runtime protection. Boundaries: route handlers,
Server Actions, webhooks, forms, query strings, URL params. AI-generated code failed XSS defence in 86% of
samples and log-injection in 88% in one large study — assume output encoding is missing until proven.

- **SQL:** parameterise, never interpolate. Applies inside ORMs too — validate objects before passing to
  `where`, and never use raw-unsafe query methods with user input.
- **NoSQL/operator injection:** Domain 2.
- **Command injection:** use array-argument APIs (`execFile`, `subprocess.run([...])`) that don't spawn a
  shell; allowlist inputs.
- **Template injection (SSTI):** AI "friendly error" pages that concatenate user input into a template the
  engine then evaluates can become RCE. Pass values as data parameters; never build template source from a
  request.
- **XSS:** default to escaped output; treat `dangerouslySetInnerHTML`, `v-html`, `innerHTML`,
  `document.write`, and disabled auto-escaping as findings. Where raw HTML is required, sanitise with a
  maintained library (DOMPurify) against an allowlist. Strong CSP is the backstop (Domain 11).

---

## 6. APIs & Server Actions

**Every route handler and Server Action is a public POST endpoint** — anyone can hit it with `curl`
regardless of your UI (casebook #3). AI generates them as if only the UI calls them. Each needs, at the top,
in order: **(1) input validation → (2) authentication → (3) authorization** (ownership/role). Enumerate every
endpoint and confirm all three; an endpoint that returns or mutates user data with none is Critical/High.

For autonomous agents and automation with API access, add an **approval gate for destructive/irreversible
actions** and keep dev/prod credentials separate (casebook #2).

---

## 7. Rate limiting & DoS

AI almost never adds limits. Mandatory on: auth (login/register/reset/OTP), AI/LLM calls (a single user can
drain your monthly budget in minutes), email/SMS senders, file processing, and any expensive or
externally-billed op.

- **Combine per-IP and per-user** — IP-only is beaten by rotating IPs, user-only by making accounts.
- **Don't store counters where the user can reset them** (a public DB table is resettable via the API) — use
  Redis (Upstash), a private-schema table, or edge/gateway limits.
- **Don't let a spoofed `X-Forwarded-For` bypass the limiter** — derive the client IP from the trusted proxy.
- **Hard spending caps** on every cloud/AI provider + per-user quotas (hard, not advisory) + billing alerts.
- **ReDoS:** an AI regex with nested quantifiers can catastrophically backtrack and freeze the server; prefer
  vetted validators, add request timeouts.
- **Long-input DoS:** cap input size *before* expensive hashing/parsing (e.g. reject passwords over 128
  chars, bodies over a sane limit at the edge).

*(field note)* Set body-size limits deliberately for your real payloads. A framework default that's too low
(e.g. a 1 MB Server-Action body cap) silently breaks legitimate uploads; too high invites abuse. Also: a
session-mode DB pooler can exhaust its client slots under load — pair an idle timeout with a transaction
pooler, and don't set the pool max so low that builds break. Availability is a security property too.

---

## 8. Payments & billing

- **Never trust a client-submitted price** — the classic vibe-coded bug is `unit_amount: req.body.price`;
  the attacker sets it to `1`. Look prices up server-side, ideally via a provider Price ID.
- **Verify webhook signatures against the raw body** — parsing JSON first destroys the signature. An
  unverified webhook lets anyone POST a fake "payment succeeded".
- **Idempotency:** store processed event IDs and skip duplicates — providers retry.
- **Validate subscription status server-side per request** against your DB (synced by webhooks), not a
  login-time session value or a stale JWT claim.
- Session metadata (user ID, plan) is set server-side when creating the session, never from the client.

---

## 9. AI / LLM & agents

- **Provider keys are server-side only** — no `NEXT_PUBLIC_OPENAI_API_KEY`, nothing in a mobile bundle. The
  client talks to your backend; your backend calls the model.
- **Cap spend twice:** provider hard limits *and* in-app per-user/tier token quotas with hard cut-offs.
- **Prompt injection (OWASP LLM01)** — direct and indirect. Keep system and user content in separate roles;
  never concatenate raw user text into the system prompt. For higher-stakes flows, filter input, validate
  output before acting, and don't give user-facing chat powerful tools.
- **Treat model output as untrusted input** — sanitise before rendering as HTML, never execute unsandboxed,
  validate every tool/function parameter against a schema and allowlist. Least privilege for tools (read-only
  where possible), log every invocation.
- **MCP / tool servers:** tool descriptions are attacker-controllable ("tool poisoning", OWASP MCP03) and can
  mutate after approval — pin/trusted sources only, review tool definitions, and don't auto-approve tool
  calls that touch secrets or the filesystem.

---

## 10. Uploads & SSRF

**Uploads:** validate type by **magic bytes, not extension**; enforce size limits server-side; rename to
server-generated IDs (never trust the client filename); serve from a separate origin/bucket with no execute
permission (casebook #4).

**SSRF:** any feature that fetches a **user-supplied URL** (link previews, image proxies, webhook testers,
import-from-URL) can be turned inward. Allow only `http`/`https`; resolve the hostname and **block private and
link-local ranges** (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` — cloud
metadata — `::1`) before the request; re-check after redirects.

---

## 11. Transport, headers, CORS & CSRF

- **HTTPS everywhere + HSTS.** Without TLS, a session cookie captured on the path is replayed with no cracking
  needed.
- **Security headers, set globally once:** `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`.
  *(field note)* Prefer a **nonce-based CSP** over `unsafe-inline` for scripts. Ship the stricter policy in
  `Content-Security-Policy-Report-Only` first, watch the violation reports for a few days, then enforce — so
  you don't break a real inline script on launch day. Whitelisted external hosts (e.g. flag/CDN images) must
  be added to the matching directive or they silently fail.
- **CORS:** never `Access-Control-Allow-Origin: *` on authenticated endpoints, never reflect `Origin`
  unconditionally; `Allow-Credentials: true` only with a specific origin allowlist.
- **CSRF:** for cookie sessions, set `SameSite=Lax`/`Strict` **and** require a CSRF token on state-changing
  endpoints. Token-in-header APIs with no cookies are largely immune — confirm the session truly isn't
  cookie-borne.
- **Open redirects:** validate any `redirect`/`next`/`callback` param against an internal allowlist.

---

## 12. Deployment & configuration

- **Debug off** in production (debug pages leak stack traces, env vars, paths). **No public source maps.**
- **`.git` must not be web-reachable** — `https://site/.git/HEAD` returning content exposes full history and
  any secret ever committed. Broad scans found large fractions of vibe-coded apps leaking `.env` and `.git`.
- Remove test/debug/seed endpoints and hardcoded test creds before shipping.
- **Environment separation:** prod / preview / dev get different keys; preview URLs are often guessable and
  must never hold prod or live-payment keys.
- **Confirm the platform's visibility setting** — public-by-default is the fastest breach (casebook #1, and
  the 380k-apps exposure study).
- Generic client errors (message + correlation ID); full detail to server logs only. Fail fast at boot if a
  critical env var is missing. Put a CDN/WAF in front for DDoS absorption and edge limits.

---

## 13. Supply chain & the AI build pipeline

This is the threat class the older checklists barely name — audit the *builder*, not just the *build*.

- **Slopsquatting (casebook #8):** AI invents package names (~1 in 5 suggestions reference a non-existent
  package) and attackers pre-register them. Verify every unfamiliar dependency exists on the registry with
  real download history, a real maintainer, and a publish date that isn't last week. Red flags: <1,000 weekly
  downloads, published in the last 30 days, one character off a popular name, or a plausible mashup of two.
- **Pin exact versions** in production and **commit lockfiles**. Run the ecosystem audit (`npm audit`,
  `pip-audit`, `govulncheck`, `bundle audit`, `cargo audit`) and fix high/critical. Automate with
  Dependabot/Renovate/Snyk.
- **Install scripts run on every install** — the vector in the npm worms (casebook #7). Be suspicious of
  postinstall in unfamiliar packages.
- **Agent hygiene (casebook #7):** never run AI CLIs with blanket permission-skipping flags
  (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`) — malware reaches for exactly these. Use
  the agent's permission/hook system: read-only by default, approval gates on shell and writes, review any
  `.claude`/agent config that arrives via a cloned repo before opening it.
- **Patch known-exploited vulnerabilities fast.** A perfectly written app is still breached through an
  unpatched framework/dependency. Keep the framework, runtime, auth library, and DB client current, and treat
  any entry on a known-exploited-vulnerability list (CISA KEV, UK NCSC Early Warning) for something you run as
  a drop-everything patch. See `professional-audit-methodology.md` for the threat-intelligence routine.
- **Patch the runtime, not just packages.** The Node.js runtime itself ships regular security releases — the
  2026 batches included unauthenticated process-crash DoS (e.g. a `__proto__` request header, or TLS
  `SNICallback` throwing) and a TLS wildcard-certificate verification bypass that breaks multi-tenant SaaS
  cert validation. Track your runtime's security releases and upgrade the patch line promptly; `npm audit`
  won't flag a runtime CVE.
- **Monoculture = concentrated blast radius.** AI builders funnel almost everyone onto the *same* stack —
  Next.js + React Server Components + Vercel + Supabase — so a single flaw in that stack hits a huge fraction
  of vibe-coded apps at once. This isn't hypothetical: React2Shell (CVE-2025-55182, CVSS 10.0 unauthenticated
  RCE in React Server Components, with the Next.js track CVE-2025-66478) plus its follow-ups
  CVE-2025-55184 (DoS) and CVE-2025-55183 (server source-code exposure), the App Router DoS chain
  (CVE-2026-23869 / CVE-2026-23864), the Next.js middleware bypass (CVE-2025-29927, casebook #5), and the
  Supabase Auth OIDC bypass (CVE-2026-31813) all landed inside a single year. If you ride the common stack,
  **subscribe to its advisories** (Next.js/React security releases, Supabase, Node.js) and patch on release —
  you share the monoculture's blast radius whether you asked to or not.

---

## 14. Mobile (React Native / Expo / native)

- **The JS bundle is not secret** — every string in it (including Hermes bytecode, `EXPO_PUBLIC_*`,
  `react-native-config`) is extractable on-device. Any call needing a secret key goes through a backend
  proxy; the app sends its session token.
- **Store tokens in the OS keystore** (`expo-secure-store`, `react-native-keychain`), never `AsyncStorage`
  (plaintext on disk).
- **Deep links are attacker-triggerable** — validate/sanitise every parameter, never carry secrets or
  access-granting IDs, never do destructive actions from deep-link params without confirmation.
- **Biometric auth must be cryptographic, not a boolean** — an `isAuthenticated = true` check is hookable;
  use a server challenge signed by a hardware-backed key. Consider certificate pinning for high-value APIs.

---

## 15. Logging & monitoring

- **Never log secrets or PII** — scrub emails, passwords, tokens, connection strings, payment data from every
  logger/`console.log`/`print`/error handler. AI-inserted `console.log(req.body)` is a classic credential
  dump.
- **Client errors generic; server logs detailed.** Never return `err.message`/`err.stack`/`traceback` to the
  client.
- **Ship error tracking + uptime monitoring before launch** (Sentry, Datadog). Alert on abnormal auth
  failures, usage spikes, and brand-impersonation (casebook #6). Keep a tamper-resistant audit log of
  security-relevant actions (logins, role changes, deletions).

---

## 16. Privacy & compliance

- Publish a Privacy Policy and Terms; add cookie consent if you run analytics.
- Know GDPR/CCPA obligations if you have regulated users; disclose what you collect and why.
- Map personal data end-to-end; send third parties only the fields they need.
- **Provide account/data deletion** — its absence is both a compliance gap and a trust problem.
- Encrypt sensitive data at rest and in transit; minimise what you store. Have a written incident-response
  plan before you need it.

---

## 17. Business logic

Not a code bug, just as costly, and invisible to unit tests. Check: negative amounts, infinitely stacked
discounts, restartable free trials, self-referral loops, promo-code reuse, quantity/price tampering. These
pass every green test and still bleed money — reason about them per feature, adversarially.
