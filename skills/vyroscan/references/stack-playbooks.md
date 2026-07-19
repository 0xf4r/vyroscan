# Stack playbooks — non-JavaScript & framework specifics

The 17 domains are language-agnostic; this file makes them concrete per stack. **Detect the stack first**
(the scanner does this, or check the manifest file), then load the relevant section. The universal doctrine
never changes: the client is hostile, enforce authorization server-side, validate at the boundary, don't ship
secrets. Only the idioms differ.

Most AI builders funnel toward Next.js + Supabase, so that path is covered in depth in `domains.md`. These
sections give the same rigour to everything else.

---

## Python — Django

- **Manifest:** `requirements.txt` / `pyproject.toml` with `django`; `settings.py`, `urls.py`, `models.py`.
- **The #1 AI mistake:** `DEBUG = True` shipped to production — leaks stack traces, settings, and SQL. Also a
  hardcoded `SECRET_KEY`, and `ALLOWED_HOSTS = ['*']`.
- **Authorization:** the ORM doesn't scope by user — `Model.objects.get(pk=id)` is an IDOR unless you filter
  by owner: `get_object_or_404(Model, pk=id, owner=request.user)`. Class-based views need
  `LoginRequiredMixin`/`UserPassesTestMixin`; DRF needs `permission_classes` on *every* viewset, not just
  some.
- **Injection:** avoid `.raw()` and `.extra()` with f-strings; use ORM params or `params=[...]`. Templates
  auto-escape — `mark_safe` / `|safe` disables it (XSS).
- **Secrets/CSRF:** keep `SECRET_KEY` in env; Django's CSRF middleware is on by default — flag any
  `@csrf_exempt`. Passwords: use Django's `make_password` (PBKDF2/Argon2), never custom hashing.
- **Patterns to grep:** `DEBUG\s*=\s*True`, `ALLOWED_HOSTS\s*=\s*\[['"]\*`, `SECRET_KEY\s*=\s*['"]`,
  `\.raw\(|\.extra\(`, `@csrf_exempt`, `mark_safe\(`.

## Python — Flask / FastAPI

- **Manifest:** `flask` / `fastapi` + `uvicorn`.
- **The #1 AI mistake:** no auth dependency on routes. Flask has no built-in auth — every `@app.route` that
  touches data needs an explicit check. FastAPI: put auth in a `Depends(...)` on the route/router, and
  remember it's opt-in per route.
- **Injection:** raw `cursor.execute(f"... {x}")` is classic; use параmeterised `execute(sql, (x,))` or an ORM
  (SQLAlchemy — validate with Pydantic first). `render_template_string` with user input is SSTI → RCE.
- **Validation:** FastAPI + Pydantic gives you boundary validation for free — use it; Flask has none, add it.
- **Debug:** `app.run(debug=True)` exposes the Werkzeug console (RCE). Never in prod.
- **Patterns:** `execute\s*\(\s*f["']`, `render_template_string\s*\(`, `debug\s*=\s*True`, routes with no
  `Depends`/decorator auth.

## Ruby on Rails

- **Manifest:** `Gemfile`, `config/routes.rb`, `app/controllers`.
- **The #1 AI mistake:** **mass assignment** — trusting `params` without strong parameters. Always
  `params.require(:x).permit(:a, :b)`; a bare `Model.update(params[:model])` lets an attacker set `admin:
  true`.
- **Authorization:** authentication (Devise) ≠ authorization. Scope queries to the user
  (`current_user.orders.find(params[:id])`), or use Pundit/CanCanCan on every action. Bare
  `Model.find(params[:id])` is an IDOR.
- **Injection:** never string-interpolate into `where("... #{x}")` — use `where("x = ?", x)`. `html_safe` /
  `raw` disables escaping (XSS).
- **Secrets:** use `Rails.application.credentials` / env, not literals; CSRF protection
  (`protect_from_forgery`) is default — flag `skip_before_action :verify_authenticity_token`.
- **Patterns:** `permit!`, `\.update\(params\[`, `where\(["'][^"']*#\{`, `\.html_safe|raw\(`,
  `skip_before_action :verify_authenticity_token`.

## PHP — Laravel

- **Manifest:** `composer.json` with `laravel/framework`, `routes/`, `app/Http/Controllers`.
- **The #1 AI mistake:** **mass assignment** via `Model::create($request->all())`; set `$fillable` explicitly
  and pass `$request->validated()`. Also `Model::find($id)` without an ownership scope (IDOR).
- **Authorization:** use middleware (`auth`), Policies, and Gates on every route/controller — not just hidden
  UI. Route-model binding still needs an authorization check.
- **Injection:** Eloquent/query-builder parameterise; `DB::raw()` / `whereRaw()` with user input do not.
  Blade `{{ }}` escapes; `{!! !!}` does not (XSS).
- **Secrets/debug:** `.env` holds secrets and must be gitignored; `APP_DEBUG=true` in prod leaks everything
  via the Ignition error page (has had RCE history). `APP_KEY` must be set.
- **Patterns:** `->all\(\)` into create/update, `DB::raw\(|whereRaw\(`, `\{!!`, `APP_DEBUG\s*=\s*true`.

## Go

- **Manifest:** `go.mod`.
- **The #1 AI mistake:** SQL built with `fmt.Sprintf` into `db.Query(...)`; use `db.Query("... $1", x)` /
  prepared statements. Command exec with `exec.Command("sh", "-c", userInput)` is injection — pass args as a
  slice, no shell.
- **Authorization:** middleware ordering matters — an auth middleware must actually wrap the protected
  handler; it's easy to register a route outside the protected group. Verify ownership in the handler.
- **Errors/secrets:** don't return raw `err` to the client; keep keys in env. `html/template` auto-escapes
  (safe) — `text/template` does **not** for HTML output (XSS).
- **Patterns:** `fmt\.Sprintf\([^)]*(SELECT|INSERT|UPDATE|DELETE)`, `exec\.Command\([^)]*"-c"`,
  `text/template` used for HTML.

## Java — Spring Boot

- **Manifest:** `pom.xml` / `build.gradle` with `spring-boot`.
- **The #1 AI mistake:** disabling protections to "make it work" — `http.csrf().disable()`,
  `permitAll()` on sensitive routes, or `@CrossOrigin(origins = "*")`. Method security
  (`@PreAuthorize`) missing on service methods.
- **Injection:** never concatenate into `createQuery`/native SQL; use JPA params or prepared statements.
- **Secrets:** externalise to env/secrets manager, not `application.properties` in the repo. Actuator
  endpoints must not be publicly exposed (they leak env/health/heap).
- **Patterns:** `csrf\(\)\.disable\(\)`, `permitAll\(\)`, `@CrossOrigin\(origins\s*=\s*"\*"`,
  `createQuery\([^)]*\+`, exposed `management.endpoints`.

## Firebase / Firestore (any client)

- Covered conceptually in `domains.md` Domain 2 — the essentials: never `allow read, write: if true` or `if
  request.auth != null` (still exposes everything to any logged-in user); **subcollections need their own
  rules**; Storage rules must check `contentType`, `size`, and path ownership; prefer custom claims for roles.
  The Tea app breach (casebook #4) was an unauthenticated Storage bucket — test buckets and collections
  unauthenticated.

## Mobile — Flutter / React Native / native

- **Manifest:** `pubspec.yaml` (Flutter), `package.json` with `react-native`/`expo`.
- **The #1 AI mistake:** secrets in the app bundle. Every string in a mobile binary is extractable — Dart
  compiled code, Hermes bytecode, `EXPO_PUBLIC_*`, `.env` bundled at build. Any secret-bearing call goes
  through a backend proxy (Domain 14).
- **Storage:** tokens in the OS keystore (`flutter_secure_storage`, `expo-secure-store`,
  `react-native-keychain`), never `SharedPreferences`/`AsyncStorage` (plaintext).
- **Transport:** deep links are attacker-triggerable; validate params. Consider certificate pinning.
- **Patterns:** hardcoded keys in `lib/`, `EXPO_PUBLIC_[A-Z_]*(KEY|SECRET)`, `AsyncStorage.*token`,
  `SharedPreferences` for tokens.

---

## Cross-stack truth

Every stack above has the *same* top-two failures in AI-generated code: **(1) an endpoint that authenticates
but never checks the caller owns the resource (IDOR), and (2) trusting the request body** (mass assignment,
unparameterised queries, client-set prices/roles). Whatever the language, spend your first hour there. The
syntax changes; the doctrine doesn't.
