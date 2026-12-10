# Headless sign-in and kept sessions

Status: spec, 2026-12-10. Branch `neon/headless`. Release: v0.2.0.

## Why

webauth today does one kind of sign-in: the browser goes to Grid's page at
app.visigrid.app and comes back to `/auth/callback`. VisiOffice does
another: it shows its own sign-in, signup, two-step and password pages,
and its server checks them with Grid's trusted-app account API, so a
person never leaves the app's site. VisiWrite wants the VisiOffice kind,
and so will VisiStaff. Rather than copy VisiOffice's code into each app,
webauth gets it as a second mode, and VisiOffice moves to it later.

Second, webauth holds sessions in memory, so every deploy of VisiCal or
Visi Mail signs everyone out. The README already plans a `SessionStore`;
this builds it, with a Postgres store.

Apps on v0.1.0 (VisiCal, Visi Mail, Deck's relay branch) must keep working
unchanged after upgrading: `New`, its routes, cookies and JSON stay as they
are, and the in-memory store stays the default.

## Sources to port from

Read these before writing code. Port behaviour and wording; do not
redesign.

- VisiOffice, read-only, `/home/rdo/Code/visioffice-api`: `signin.go`
  (forms, Grid calls, how each Grid answer is shown), `account.go`
  (`accountScreen` and its template, `verifyEmail`, `gridToken`),
  `account.css`, `logins.go` (memory and Postgres session stores).
- A VisiWrite port of the same, read-only,
  `/home/rdo/Code/VisiWrite/visiwrite-web-signin` branch
  `neon/headless-signin`: `server/signin.go`, `server/logins.go`,
  `server/account.css`, `server/migrations/002_sessions.sql`, and its
  tests in `server/signin_test.go`. It passed its suites and covers the
  same ground; reuse its tests where they fit. Its spec is
  `docs/headless-sign-in.md` there.
- Grid, read-only, `/home/rdo/Code/Visi/visigrid/api`:
  `internal/controllers/app_auth.go` and `internal/models/trusted_apps.go`
  for the exact request and reply shapes of `/api/apps/auth/*` and
  `/api/auth/verify/{token}`.

## 1. Session store

As the README's "Sessions are held in memory" section plans, with these
details:

```go
type SessionStore interface {
	Get(ctx context.Context, id string) (*Session, error)    // nil, nil when absent or expired
	Put(ctx context.Context, s *Session) error
	Delete(ctx context.Context, id string) (*Session, error) // the session removed, if any
	DeleteExpired(ctx context.Context, now time.Time) error
}
```

- `Config.Sessions SessionStore`; nil means `NewMemoryStore()`, which
  behaves exactly as today.
- `Session.ID` stays the hash of the cookie value (`sessionID`). Nothing
  else about a session is secret; no token is stored.
- `Current` and `Valid` treat a store error as signed out and log it
  through `Logf`. `SessionEnded` runs only after a `Delete` that removed a
  session (logout, or replaced by a new sign-in in the same browser).
- `Valid` runs before every write of a long-lived response, so it reads
  through a short cache (`Config.ValidCache`, default 5 seconds; 0 keeps
  the default, a negative value turns it off). `Delete` on this server
  clears the entry at once. Document that another server may honour a
  deleted session for up to the cache's lifetime.
- Expired sessions are swept by `DeleteExpired` on a timer the package
  runs (hourly) while an `Auth` is open. Add `Close()` to stop it; `Close`
  is safe to call more than once and on an `Auth` whose timer never
  started.
- Sign-ins in progress (the redirect mode's transactions) stay in memory.

### `pgstore`

A subpackage `github.com/VisiOffice/webauth/pgstore`, so apps that do not
use it never build pgx:

- `pgstore.New(pool *pgxpool.Pool, table string) (*Store, error)`. The
  table name defaults to `webauth_sessions` when empty and must be a plain
  SQL identifier (`[a-z_][a-z0-9_]{0,62}`); refuse anything else.
- `(*Store).Migrate(ctx)`: `CREATE TABLE IF NOT EXISTS` with `id text
  primary key, issuer text, subject text, email text, name text,
  created_at timestamptz, expires_at timestamptz`, and an index on
  `expires_at`. Idempotent. Apps may instead run the SQL themselves:
  export it as `pgstore.Schema(table string) string`.
- `Get` filters `expires_at > now()`. `Delete` uses `DELETE ... RETURNING`.
- Tests run against `WEBAUTH_TEST_DATABASE_URL`, each in its own table.
  Without that variable they start a throwaway server with `initdb` and
  `pg_ctl`, as VisiWrite's `server/catalog_test.go` does (copy its helper).
  Without either they skip, unless `CI` is set, in which case they fail.
  Add a Postgres service to `.github/workflows/test.yml` and set the
  variable there.

## 2. Headless mode

A second constructor; `New` is untouched.

```go
func NewHeadless(ctx context.Context, cfg Config, h HeadlessConfig, hooks Hooks) (*Auth, error)

type HeadlessConfig struct {
	// Product is the app's name on every page and message: "VisiWrite".
	Product string
	// AccountAPI is where Grid's account API lives. Default cfg.Issuer.
	AccountAPI string
	// TurnstileSiteKey is the public key of the suite's Turnstile widget.
	// Empty turns the widget off (development, tests).
	TurnstileSiteKey string
	// Stylesheet is an app-relative URL of the account pages' stylesheet.
	// Empty serves the package's own at /auth/account.css.
	Stylesheet string
	// SignupMessage is the line under "Create your account". Optional.
	SignupMessage string
}
```

- `cfg` is the same `Config`: `Issuer`, `ClientID`, `ClientSecret`,
  `PublicOrigin`, `Production`, `SessionTTL`, `CookiePrefix`, `Sessions`,
  `HTTPClient`, `Now`, `Logf`. Validation of origin, issuer and cookie
  prefix is the same as `New`'s. No discovery request is made.
- Identity: a 200 reply's `sub`, `email` and `name` become
  `Identity{Issuer: cfg.Issuer, Subject: sub, ...}`, exactly the identity
  `New`'s redirect flow produces for the same account, so an app can
  switch modes without losing anyone's data. Test that equality against
  the fixture's redirect flow.
- `Hooks.AfterSignIn(s, "", returnPath)` runs after a headless sign-in
  too; its answer is where the browser goes.

### Routes

`(*Auth).Routes(mux)` on a headless `Auth` adds:

| Route | GET | POST (same origin) |
|---|---|---|
| `/auth/login` | sign-in form | Grid `login`: a session, the two-step form, the confirm-your-email page, or the form again with a message |
| `/auth/signup` | create-account form | Grid `register`: "check your email" |
| `/auth/mfa` | 303 to `/auth/login` | Grid `mfa`, challenge from the two-step cookie |
| `/auth/resend` | 303 to `/auth/login` | Grid `resend` |
| `/auth/forgot` | reset-request form | Grid `forgot`; the same answer whether or not the account exists |
| `/auth/reset?token=` | new-password form | Grid `reset` |
| `/auth/verify?token=` | Grid `GET /api/auth/verify/{token}`, then 303 to `/auth/login?confirmed=1` | |
| `/auth/callback` | 303 to `/auth/login` | |
| `/auth/account.css` | the stylesheet, cacheable | |
| `/api/auth/session`, `/api/auth/logout` | unchanged | |

Export the handlers too, as `New`'s are, for apps that route by hand.

- Every POST must pass `SameOrigin`, else 403 and Grid is not called.
  Bodies are capped at 16 KiB (413 over it).
- The return path is read from `return`, the suite's convention, or from
  `return_to` (VisiOffice and VisiWrite links), carried through every form
  as a hidden field, and passed through `SafeReturn`.
- Passwords under 8 characters are refused before Grid is called. A 404
  from Grid's `register` (signups closed) shows "New accounts aren't open
  yet."
- Grid calls: `POST {AccountAPI}/api/apps/auth/{route}`, JSON, HTTP Basic
  with the client id and secret, 15-second timeout, reply read up to
  64 KiB. The form's `cf-turnstile-response` goes in `X-Turnstile-Token`
  on `login`, `register`, `resend` and `forgot`.
- Answers as VisiOffice's `identity` and `problem`: 200 sign-in; 202 with
  a `challenge_id` (at most 512 bytes) is two-step; 403
  `email_unverified` is the confirm page with a resend form; 422
  `captcha*`, 429, and 5xx or network failure have their shared messages.
  Wording is VisiOffice's with "VisiOffice" replaced by `Product`.
- A new sign-in replaces any session the browser had (`startSession`), as
  the redirect flow does.

### Cookies

The session cookie is the one `New` uses (`<prefix>_session`, `__Host-`
and Secure in production, HttpOnly, SameSite=Lax). The two-step challenge
goes in `<prefix>_mfa`, same flags, 300 seconds, cleared on success.

### Pages

- `html/template`, no script of the package's own. Turnstile's script from
  `https://challenges.cloudflare.com` is the only script, only on forms that
  need a human check, and only when a site key is set.
- A Content-Security-Policy on every page: `default-src 'self'; object-src
  'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, plus
  `script-src` and `frame-src` for `https://challenges.cloudflare.com` when
  Turnstile is on. `Referrer-Policy: same-origin`, `Cache-Control:
  no-store`.
- Every field labelled, correct `autocomplete` (`username`,
  `current-password`, `new-password`, `one-time-code`, `name`, `email`),
  visible focus, errors in `role="alert"`.
- The package's stylesheet is neutral (adapted from VisiOffice's
  `account.css`), so it suits any suite app.

### Logging

Never log a password, a reset or verify token, a two-step code or
challenge id, the client secret, or a session cookie. Log Grid failures by
route and status only.

## 3. Fixture

Extend `fixture` so apps can test headless sign-in without their own
stand-in: `/api/apps/auth/{login,mfa,register,resend,forgot,reset}` and
`/api/auth/verify/{token}`, checking HTTP Basic against the client it was
given. Its users gain an optional password; add a user that needs two-step
(fixed code), one whose email is unverified, and faults for the answers in
"Answers" above (captcha refusal, 429, 5xx, signups closed). A user's
subject must be the same in both modes.

## 4. Docs and release

- README: a "Headless sign-in" section (config, routes, what Grid must
  have: the client listed in `settings.trusted_apps`, the app's hostname
  in the Turnstile widget, optionally a `settings.mail_brands` entry), and
  replace "Sessions are held in memory" with how to use `pgstore`.
- A `CHANGELOG.md` entry for v0.2.0. Tag after merge; not part of this
  branch.

## Tests

All existing tests must still pass unchanged, except where a test reads
the session map directly. New tests, at least:

1. Memory store: same behaviour as v0.1.0 (the existing suite) with
   `Sessions` nil.
2. A store that errors: `Current` and `Valid` say signed out and log.
3. `Valid`'s cache: a logout on the same `Auth` takes effect at once; a
   delete made directly in the store takes effect within the cache time.
4. `pgstore`: put, get, expiry, delete returning the session, sweep,
   migrate twice, refuse a bad table name; a session survives a new `Auth`
   on the same store (a restart).
5. Headless sign-in: session cookie set, redirect to a safe return path
   from `return` and from `return_to`; unsafe paths (`//evil`,
   `https://evil`, `/\evil`) fall back to `/`; `AfterSignIn` decides the
   destination.
6. Wrong password, captcha refusal, 429, 5xx, network failure: the form
   again with the message, no session.
7. Two-step: the challenge cookie set, a good code signs in and clears it,
   a bad code shows the form again, a missing cookie goes back to sign-in.
8. Unverified email; resend.
9. Signup: short password refused locally, 400 field errors, 200, 404.
10. Forgot, reset (bad token refused locally, short password, expired,
    success), verify (success, bad token, Grid down).
11. Every POST without `Origin`, with `Origin: null`, from another origin,
    or with `Sec-Fetch-Site: cross-site`: 403 and Grid never called.
12. Grid receives Basic auth with the configured client on every call, and
    the Turnstile header only where listed.
13. The identity from a headless sign-in equals the identity from a
    redirect sign-in for the same fixture user.
14. Pages: CSP present, Turnstile script only when a site key is set,
    labels and autocomplete present, `Product` shown, no secret in any
    page or log line (capture `Logf`).

`gofmt -l .` must be empty and `go vet ./...` and `go test -race ./...`
must pass, with the `pgstore` tests running, not skipped.
