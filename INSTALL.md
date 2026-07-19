# Installing Vyroscan

Vyroscan is a Claude Code **skill** (with a bundled command, subagent, and scanner script). Pick the option
that fits. All of them start from the public repo: `https://github.com/0xf4r/vyroscan`.

The skill is the folder `skills/vyroscan/` inside the repo. Wherever you install it, that folder must end up
at `.claude/skills/vyroscan/` (per-project) or `~/.claude/skills/vyroscan/` (global).

## Option A — Project-local (recommended for a single app)

Protects one app, and commits with the repo so your whole team (and Claude, in that repo) gets it.

```bash
git clone https://github.com/0xf4r/vyroscan.git /tmp/vyroscan
mkdir -p .claude/skills .claude/commands .claude/agents
cp -r /tmp/vyroscan/skills/vyroscan .claude/skills/vyroscan
cp /tmp/vyroscan/commands/vyroscan-audit.md .claude/commands/   # optional: the /vyroscan-audit command
cp /tmp/vyroscan/agents/vyroscan-auditor.md .claude/agents/     # optional: the deep-audit subagent
rm -rf /tmp/vyroscan
```

Result:
- `.claude/skills/vyroscan/` → auto-triggers on security-relevant work in this project.
- `/vyroscan-audit` → available as a slash command.
- `vyroscan-auditor` → available as a subagent.

## Option B — Personal / global (all your projects)

Install once into your home config; it applies to every project you open with Claude Code.

```bash
git clone https://github.com/0xf4r/vyroscan.git /tmp/vyroscan
mkdir -p ~/.claude/skills ~/.claude/commands ~/.claude/agents
cp -r /tmp/vyroscan/skills/vyroscan ~/.claude/skills/vyroscan
cp /tmp/vyroscan/commands/vyroscan-audit.md ~/.claude/commands/
cp /tmp/vyroscan/agents/vyroscan-auditor.md ~/.claude/agents/
rm -rf /tmp/vyroscan
```

## Option C — As a plugin

This repo ships a `.claude-plugin/plugin.json`, so it can also be installed through Claude Code's plugin
system. Use `/plugin` inside Claude Code and point it at `0xf4r/vyroscan`. (The copy method above works
everywhere and needs no marketplace setup — use it if the plugin flow isn't available in your client.)

## Don't do this

- **Don't clone the whole repo into your project as the skill.** The repo root is a plugin wrapper; the skill
  is `skills/vyroscan/`. Copy that folder in, as shown above.
- **Don't nest a second git repo** inside your app — clone to `/tmp` and copy, then delete the clone.

## Verify it's active

Ask Claude something security-relevant — e.g. "audit this app for security issues" or "is my Supabase setup
safe?" — and it should invoke Vyroscan. Or run the scanner directly, no Claude needed:

```bash
bash .claude/skills/vyroscan/scripts/vyroscan.sh .
```

## The scanner works standalone too

`scripts/vyroscan.sh` is plain Bash (needs only `bash`, `grep`, `git`, and optionally `curl`). Run it in CI
or a git pre-commit hook independently of Claude — it exits non-zero on any critical finding:

```bash
# CI example
bash .claude/skills/vyroscan/scripts/vyroscan.sh . || exit 1
```

## Windows

The commands above are for **macOS and Linux** (they also work on Windows under **Git Bash** or **WSL**). For
native **PowerShell**, use these equivalents:

```powershell
git clone https://github.com/0xf4r/vyroscan.git $env:TEMP\vyroscan
New-Item -ItemType Directory -Force .claude\skills, .claude\commands, .claude\agents | Out-Null
Copy-Item -Recurse $env:TEMP\vyroscan\skills\vyroscan .claude\skills\vyroscan
Copy-Item $env:TEMP\vyroscan\commands\vyroscan-audit.md .claude\commands\
Copy-Item $env:TEMP\vyroscan\agents\vyroscan-auditor.md .claude\agents\
Remove-Item -Recurse -Force $env:TEMP\vyroscan
```

The skill, command, and subagent are plain Markdown and work identically on every OS. Only the standalone
scanner (`vyroscan.sh`) needs a Bash shell — on Windows run it under **WSL** or **Git Bash**.

## Requirements

- Claude Code (for the skill/command/subagent). The Markdown references are readable on their own, and the
  scanner runs without Claude.
- The skill/command/subagent are cross-platform (macOS, Linux, Windows).
- The `vyroscan.sh` scanner needs Bash: native on macOS/Linux; on Windows use WSL or Git Bash.
