---
description: Run a full Vyroscan security audit of the current app and write a prioritised report.
argument-hint: "[path|full]"
---

Run a complete security audit using the **vyroscan** skill. Load the skill and work through its process
end to end.

Scope: `$ARGUMENTS` if provided (a directory, a subsystem, or "full"); otherwise audit the whole repository.

Steps:

1. **Recon.** Detect the stack, framework, database, auth method, payment/LLM/upload features, and hosting
   platform. Note the platform's default visibility setting. List every route/endpoint, Server Action, and
   externally-reachable surface.
2. **Static pass.** Run the bundled scanner first —
   `bash skills/vyroscan/scripts/vyroscan.sh <path>` (add `--url` / `--anon-key` for live checks) — then
   the grep pattern library from `references/detection-and-pentest.md`, `gitleaks`, and the dependency audit.
   Verify any unfamiliar package on its registry.
3. **Domain pass, blast-radius order.** Secrets → database access → authentication → object-level
   authorization → injection, then the remaining domains in `references/domains.md` that apply. Skip
   technologies the app doesn't use.
4. **Confirm dynamically where possible.** For each candidate finding, name the matching black-box test from
   the pen-test playbook so it can be proven, not just asserted.
5. **Write the report** to `security/VYROSCAN-REPORT.md`:
   - Critical findings at the very top.
   - Each finding: `file:line` → name + severity → concrete attacker impact → before/after fix → "verify
     with" test.
   - A prioritised summary and a pre-launch checklist status from `references/checklist-and-prompts.md`.
   - Cite the relevant incident from `references/incident-casebook.md` where a finding matches a known
     real-world breach pattern.

Report only genuine issues. Do not modify code unless the user explicitly asks — this command produces a
report, not a patch.
