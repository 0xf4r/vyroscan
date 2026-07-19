#!/usr/bin/env bash
# vyroscan — deterministic security pre-scan for vibe-coded apps.
# Read-only. Finds the high-blast-radius mistakes AI code generators repeatedly ship,
# on any stack. Pair with the vyroscan skill for reasoning and fixes.
#
# Usage:
#   vyroscan.sh [PATH]                       # static scan of a codebase (default: .)
#   vyroscan.sh [PATH] --url https://app     # + live security-header check
#   vyroscan.sh [PATH] --url https://app --anon-key KEY   # + Supabase read-only exposure probe
#
# It never writes, never sends destructive requests, and never exfiltrates anything.
# The live Supabase probe issues READ-only GETs against tables you name and reports
# what an anonymous attacker could already read. Destructive write tests are intentionally
# NOT automated — do those by hand per references/detection-and-pentest.md.
#
# Exit code: 0 = no critical findings, 1 = at least one critical finding (CI-friendly).

set -u
ROOT="."
URL=""
ANON=""
TABLES="users profiles accounts orders payments subscriptions messages customers"

# ---- args ----
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="${2:-}"; shift 2 ;;
    --anon-key) ANON="${2:-}"; shift 2 ;;
    --tables) TABLES="${2:-}"; shift 2 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) ROOT="$1"; shift ;;
  esac
done

CRIT=0; HIGH=0; MED=0
red() { printf '\033[31m%s\033[0m\n' "$1"; }
yel() { printf '\033[33m%s\033[0m\n' "$1"; }
grn() { printf '\033[32m%s\033[0m\n' "$1"; }
hdr() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
crit(){ CRIT=$((CRIT+1)); printf '  \033[31m[CRITICAL]\033[0m %s\n' "$1"; }
high(){ HIGH=$((HIGH+1)); printf '  \033[33m[HIGH]\033[0m %s\n' "$1"; }
med(){  MED=$((MED+1));  printf '  \033[36m[MEDIUM]\033[0m %s\n' "$1"; }
ok(){   printf '  \033[32m[ok]\033[0m %s\n' "$1"; }

EXC='--exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist --exclude-dir=build --exclude-dir=.next --exclude-dir=vendor --exclude-dir=.venv --exclude-dir=venv --exclude-dir=__pycache__'
scan() { grep -rInE $EXC "$1" "$ROOT" 2>/dev/null; }
count(){ scan "$1" | wc -l | tr -d ' '; }
show() { scan "$1" | head -"${2:-3}" | sed 's/^/      /'; }

printf '\033[1mvyroscan\033[0m — scanning %s\n' "$ROOT"

# ---- stack detection ----
hdr "Stack"
STACK=""
add(){ STACK="$STACK $1"; ok "detected: $1"; }
[ -f "$ROOT/package.json" ]     && add "node/js"
grep -rqsE '"next"'     "$ROOT/package.json" 2>/dev/null && add "next.js"
grep -rqsE '"react"'    "$ROOT/package.json" 2>/dev/null && add "react"
grep -rqsE '@supabase'  "$ROOT" 2>/dev/null && add "supabase"
grep -rqsE 'firebase'   "$ROOT/package.json" 2>/dev/null && add "firebase"
{ [ -f "$ROOT/requirements.txt" ] || [ -f "$ROOT/pyproject.toml" ]; } && add "python"
grep -rqsE 'django'  "$ROOT/requirements.txt" "$ROOT/pyproject.toml" 2>/dev/null && add "django"
grep -rqsE 'flask|fastapi' "$ROOT/requirements.txt" "$ROOT/pyproject.toml" 2>/dev/null && add "flask/fastapi"
[ -f "$ROOT/Gemfile" ]       && add "ruby/rails"
[ -f "$ROOT/composer.json" ] && add "php/laravel"
[ -f "$ROOT/go.mod" ]        && add "go"
[ -f "$ROOT/pom.xml" ] || [ -f "$ROOT/build.gradle" ] && add "java/spring"
[ -f "$ROOT/pubspec.yaml" ]  && add "flutter"
[ -z "$STACK" ] && ok "no known stack markers (generic scan)"

# ---- 1. secrets in source ----
hdr "1. Secrets in source (Domain 1)"
SECRETS='sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20}|xox[baprs]-[A-Za-z0-9-]+|-----BEGIN (RSA |EC )?PRIVATE KEY-----'
n=$(count "$SECRETS")
if [ "$n" -gt 0 ]; then crit "$n possible hardcoded secret(s):"; show "$SECRETS" 5; else ok "no obvious key literals"; fi
DBURL='(postgres|postgresql|mysql|mongodb|redis)://[^/[:space:]:]+:[^/[:space:]@]+@'
[ "$(count "$DBURL")" -gt 0 ] && crit "connection string(s) with embedded credentials" || ok "no credentialed connection strings"
PUB='(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)[A-Z_]*(SECRET|PRIVATE|SERVICE|TOKEN|KEY)'
if [ "$(count "$PUB")" -gt 0 ]; then crit "private value(s) behind a PUBLIC client env prefix (shipped in bundle):"; show "$PUB" 5; else ok "no secrets behind public env prefixes"; fi
grep -rqsE 'SUPABASE_SERVICE_ROLE|service_role' "$ROOT" $EXC 2>/dev/null && {
  scan 'NEXT_PUBLIC_[A-Z_]*SERVICE_ROLE|VITE_[A-Z_]*SERVICE_ROLE' | grep -q . && crit "Supabase service_role key exposed to client — bypasses ALL RLS"; }

# ---- 2. secrets in git ----
hdr "2. Git hygiene (Domain 1/12)"
if [ -d "$ROOT/.git" ]; then
  ( cd "$ROOT" && git ls-files 2>/dev/null | grep -qE '(^|/)\.env' ) && crit ".env file is tracked by git" || ok ".env not tracked"
  ( cd "$ROOT" && git log --all --full-history -- .env 2>/dev/null | grep -q . ) && high ".env appears in git history — rotate those secrets" || ok "no .env in history"
fi
if [ -f "$ROOT/.gitignore" ]; then grep -qE '(^|/)\.env' "$ROOT/.gitignore" && ok ".env is gitignored" || high ".env not in .gitignore"; else high "no .gitignore"; fi

# ---- 3. database access control ----
hdr "3. Database access control (Domain 2)"
if echo "$STACK" | grep -q supabase; then
  scan 'USING\s*\(\s*true\s*\)' | grep -q . && crit "RLS policy USING (true) — every row exposed"
  scan 'auth\.uid\(\)\s*IS\s+NOT\s+NULL' | grep -q . && high "RLS scoped to 'any authenticated user' (auth.uid() IS NOT NULL)"
  grep -rqsiE 'ENABLE ROW LEVEL SECURITY' "$ROOT" $EXC 2>/dev/null || high "no 'ENABLE ROW LEVEL SECURITY' found anywhere — is RLS on every table?"
  yel "  → run the live Supabase probe (below) to prove it; RLS is per-table"
fi
echo "$STACK" | grep -q firebase && { scan 'allow (read|write).*if true|allow (read|write).*request\.auth\s*!=\s*null' | grep -q . && crit "Firebase rule allows any/authenticated access to everything"; }

# ---- 4. injection & dangerous sinks ----
hdr "4. Injection & dangerous sinks (Domain 5)"
SQLI='query\s*\(\s*`[^`]*\$\{|`[^`]*(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)[^`]*\$\{|execute\s*\(\s*f["'"'"']|cursor\.execute\s*\([^,)]*(\+|\.format\()|\$queryRawUnsafe|\$executeRawUnsafe'
[ "$(count "$SQLI")" -gt 0 ] && { high "possible SQL string-building with user input:"; show "$SQLI" 4; } || ok "no obvious string-built SQL"
XSS='dangerouslySetInnerHTML|v-html\s*=|\.innerHTML\s*=|document\.write\s*\('
[ "$(count "$XSS")" -gt 0 ] && { med "raw-HTML sink(s) (verify input is sanitised):"; show "$XSS" 3; } || ok "no raw-HTML sinks"
EXECS='eval\s*\(|child_process\.(exec|execSync)\s*\(|os\.system\s*\(|subprocess\.(call|run|Popen)\s*\([^]]*shell\s*=\s*True'
[ "$(count "$EXECS")" -gt 0 ] && { high "dynamic eval / shell exec (check for user input):"; show "$EXECS" 3; } || ok "no obvious eval/shell sinks"

# ---- 5. weak crypto / auth ----
hdr "5. Auth & crypto (Domain 3)"
WEAK='createHash\s*\(\s*["'"'"'](md5|sha1)["'"'"']|hashlib\.(md5|sha1)\b'
[ "$(count "$WEAK")" -gt 0 ] && { high "weak hash (MD5/SHA-1) — never for passwords:"; show "$WEAK" 3; } || ok "no MD5/SHA-1 hashing"
scan 'jwt\.decode\s*\(' | grep -vqi verify && scan 'jwt\.decode\s*\(' | grep -q . && high "jwt.decode() used — verify the signature with jwt.verify()"
LSTOK='localStorage\.(set|get)Item\s*\([^)]*(token|jwt|session|auth)'
[ "$(count "$LSTOK")" -gt 0 ] && med "auth token in localStorage (XSS-readable; prefer HttpOnly cookie)" || ok "no tokens in localStorage"

# ---- 6. logging & error leakage ----
hdr "6. Logging & errors (Domain 15)"
LOGS='console\.log\s*\([^)]*(password|token|secret|req\.body|credential)|print\s*\([^)]*(password|token|secret)'
[ "$(count "$LOGS")" -gt 0 ] && { med "possible secret/PII logging:"; show "$LOGS" 3; } || ok "no obvious sensitive logging"

# ---- 7. CORS ----
hdr "7. CORS (Domain 11)"
CORS='origin:\s*["'"'"']\*["'"'"']|Access-Control-Allow-Origin["'"'"']?\s*[:,]\s*["'"'"']?\*|cors\(\s*\)'
[ "$(count "$CORS")" -gt 0 ] && { high "wildcard/permissive CORS:"; show "$CORS" 3; } || ok "no wildcard CORS found"

# ---- 8. supply chain ----
hdr "8. Supply chain & agent hygiene (Domain 13)"
DANGER='--dangerously-skip-permissions|--yolo|--trust-all-tools'
[ "$(count "$DANGER")" -gt 0 ] && { high "permission-skipping AI-agent flag(s) in repo:"; show "$DANGER" 3; } || ok "no permission-skipping agent flags"
if echo "$STACK" | grep -q node/js; then
  { [ -f "$ROOT/package-lock.json" ] || [ -f "$ROOT/pnpm-lock.yaml" ] || [ -f "$ROOT/yarn.lock" ]; } && ok "lockfile committed" || med "no lockfile committed"
fi
grn "  → also run: npm audit / pip-audit / govulncheck, and verify unfamiliar packages are real (slopsquatting)"

# ---- 9. deployment exposure ----
hdr "9. Deployment exposure (Domain 12)"
grep -rqsiE 'debug\s*[:=]\s*true|DEBUG\s*=\s*True' "$ROOT" $EXC 2>/dev/null && med "debug mode may be enabled — must be OFF in prod" || ok "no obvious debug flags"
grep -rqsE 'productionBrowserSourceMaps\s*:\s*true' "$ROOT" 2>/dev/null && med "production source maps enabled — exposes source"

# ---- live checks ----
if [ -n "$URL" ]; then
  hdr "Live: security headers ($URL)"
  if command -v curl >/dev/null 2>&1; then
    H=$(curl -sI "$URL" 2>/dev/null)
    for want in "content-security-policy" "strict-transport-security" "x-frame-options" "x-content-type-options"; do
      echo "$H" | grep -qi "$want" && ok "$want present" || med "missing header: $want"
    done
  else med "curl not available"; fi

  if [ -n "$ANON" ]; then
    hdr "Live: Supabase read-only exposure probe"
    base="${URL%/}/rest/v1"
    for t in $TABLES; do
      r=$(curl -s "$base/$t?select=*&limit=1" -H "apikey: $ANON" -H "Authorization: Bearer $ANON" 2>/dev/null)
      case "$r" in
        '['']'|'[]') ok "$t: empty/blocked to anon" ;;
        \[*\}\]*|\[{*) crit "$t: readable by anyone with the public anon key (no login) — RLS missing/mis-scoped" ;;
        *permission*|*RLS*|*42501*) ok "$t: permission denied to anon" ;;
        '') ok "$t: no response / table absent" ;;
        *) med "$t: unexpected response — inspect manually" ;;
      esac
    done
    yel "  Write tests (PATCH/DELETE) are NOT automated. Test them manually per detection-and-pentest.md §1b."
  fi
fi

# ---- summary ----
hdr "Summary"
printf '  Critical: %s   High: %s   Medium: %s\n' "$CRIT" "$HIGH" "$MED"
if [ "$CRIT" -gt 0 ]; then red "  Ship-blocker: fix all CRITICAL findings before deploying."; exit 1
elif [ "$HIGH" -gt 0 ]; then yel "  Address HIGH findings before real users."; exit 0
else grn "  No critical/high static findings. Still run the manual playbook — logic flaws aren't greppable."; exit 0
fi
