# Professional audit methodology & threat intelligence

The domain checklists tell you *what* to look for. This file is *how a professional security firm actually
runs an engagement* — adapted so a solo builder or an AI agent can apply the same discipline to their own
vibe-coded app. It closes the gap between "I ran some greps" and "this was assessed properly."

The model below mirrors how established testing houses (e.g. NCC Group's seven-phase engagement) structure a
penetration test, reframed for self-assessment.

---

## The engagement model (adapted from professional pen-testing)

**1. Scope & goals — decide what and why first.** Don't "test everything" vaguely. Name the goal: pre-launch
sign-off, a specific risky feature (payments, a new upload flow), or satisfying a customer's security
question. The goal sets both rigour and the report format — an internal fix-list versus a shareable summary
for a prospective customer are different documents.

**2. Scoping detail — enumerate the target.** Before testing, write down the full attack surface: every
route/endpoint/Server Action, every datastore and bucket, every third-party integration, every place user
input or a user-controlled ID enters, and the hosting platform's default visibility. You cannot assess what
you haven't enumerated — most missed vulnerabilities live on surfaces nobody listed.

**3. Prepare the environment — test on staging, not production.** Use a dedicated staging/UAT deploy that
mirrors production config, with test accounts (at least two, for IDOR testing) and non-production keys. This
is the same reason the Replit incident was catastrophic: destructive testing must never touch live data.

**4. Code-assisted (white-box) testing — use the source, you have it.** Professional firms *strongly* prefer
source-code access because it finds far more than black-box probing. You're auditing your own app, so you
have the ultimate advantage: read the code **and** attack the running app. Combine automated tooling (grep
patterns, `gitleaks`, dependency audit, a SAST pass) with manual reasoning — automation finds the obvious,
human judgment finds the logic flaws. Testing is **iterative**: each finding expands the plan (a leaked key
implies checking what it unlocks; an IDOR on one endpoint implies checking all of them).

**5. Report by severity, immediately for the worst.** Critical and high findings don't wait for a tidy final
document — surface them the moment they're confirmed. Lower-severity items batch into the full report. Every
finding: location → name + severity → concrete attacker impact → before/after fix → how to verify.

**6. Wrap-up — review before finalising.** Walk the findings, confirm each reproduces, and make sure the
impact and fix are stated clearly enough that someone else could act on them.

**7. Retest — verify the fix, don't trust it.** After remediation, re-run the exact test that proved each
finding. The only three valid outcomes are *fixed* (retest passes), *unfixed* (still reproduces), or
*deferred* (accepted risk, documented). "I changed the code so it's probably fine" is not a retest. This is
also the single most important habit an AI-assisted workflow skips — the model says "fixed", and nobody
re-runs the check.

**Deliverable.** A short, shareable summary — scope, methodology, findings, and *remediation status after
retest* — is what turns an audit into trust you can show a customer. It's also the honest record that the
work was actually verified. A professional report structure: executive summary (risk in business terms) →
scope & methodology → findings (each with severity, evidence/reproduction, impact, and remediation) →
retest status → appendix of what was tested and found clean.

**Align with a recognised framework so nothing structural is missed.** Map coverage against a published
standard rather than trusting an ad-hoc list: OWASP Top 10 and the OWASP Web Security Testing Guide / Testing
Checklist for the test cases, the OWASP ASVS for depth levels, and — if the app is heading toward formal
compliance — ISO/IEC 27001 Annex A 8.26 ("application security requirements"), which requires security
requirements to be identified and built in across the application's lifecycle rather than bolted on. The 17
domains in `domains.md` are the vibe-coding-specific slice of these; the frameworks are the exhaustive
backstop that catches anything the fast path skipped.

---

## Threat intelligence — stay ahead of what's being exploited now

An app can be written perfectly and still be breached through a **known vulnerability in a dependency,
framework, or edge component** it never patched. This is the other half of security that vibe-coding ignores
entirely.

- **Track Known-Exploited-Vulnerabilities (KEV).** The vulnerabilities actually being used in attacks are
  catalogued publicly (CISA's KEV catalog; the UK NCSC's Early Warning service sends tailored alerts). Patch
  anything on those lists that you run — fast. Framework-level flaws hit vibe apps directly: the Next.js
  middleware bypass (CVE-2025-29927) was flagged by the NCSC for immediate UK mitigation precisely because so
  many apps depend on it. Being "just a small app" doesn't exempt you — mass scanners hit everyone.
- **The AI-stack monoculture is a shared fate.** Because AI builders funnel almost everyone onto Next.js +
  React Server Components + Vercel + Supabase + Node, one flaw in that stack breaches thousands of apps at
  once — React2Shell (CVE-2025-55182, CVSS 10.0 unauthenticated RCE) and its follow-ups, the App Router DoS
  chain, the middleware bypass, and the Supabase Auth OIDC bypass (CVE-2026-31813) all landed in a single
  year, plus recurring Node.js runtime crash/TLS CVEs. **Subscribe to the security advisories for every layer
  you run** (Next.js/React, Supabase, Node.js) and patch on release. Record your exact versions — an audit
  that can't state them can't assess this risk (casebook #10).
- **Patch internet-facing components first.** The highest-value targets for real-world attackers are
  internet-facing edge and framework layers — VPN gateways, load balancers, and the web framework itself —
  where one unauthenticated RCE or auth-bypass gives total control. For a vibe app that means: keep the
  framework (Next.js, etc.), the runtime, the auth library, and the database client current, and treat a KEV
  entry for any of them as a drop-everything patch.
- **Attack-surface / digital-footprint awareness.** Know everything you expose publicly — forgotten preview
  deploys, staging URLs, old subdomains, public buckets, exposed `.git`. The largest vibe-coding exposures
  were simply apps and datastores nobody realised were reachable. Periodically enumerate your own footprint
  the way an attacker would.
- **A way to be told you're vulnerable.** Publish a `/.well-known/security.txt` with a contact, so a
  researcher who finds a hole can report it instead of dropping it publicly (or selling it). A minimal
  vulnerability-disclosure path is cheap and repeatedly the difference between a quiet fix and a headline.
- **Incident readiness — assume you'll need it.** Before launch, have the boring things ready: tested
  backups and a known restore procedure (the Replit victim only recovered because the data *was*
  recoverable), a key-rotation runbook, an error-tracking/alerting pipeline so you learn of anomalies from a
  dashboard not a customer, and a one-page plan for who does what if data is exposed (contain → rotate →
  assess scope → notify). Detection and recovery are security controls, not afterthoughts.

---

## How this raises the bar for a Vyroscan audit

A grep pass finds hardcoded secrets. A *methodology* finds the endpoint nobody enumerated, verifies the fix
actually holds, and catches the unpatched framework CVE that would have made all the careful coding moot.
When running a full audit, work the engagement model end to end — enumerate, attack by blast radius, report
worst-first, and **retest** — and layer the threat-intelligence checks on top so today's actively-exploited
bug doesn't become tomorrow's incident.
