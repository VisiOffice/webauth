# webauth

Same-origin browser sign-in for a hosted app backend, shared by the Visi
apps. It supports two modes backed by the same opaque app sessions:

- **Redirect mode (`New`)**: an OpenID Connect relying party for one client
  of the suite's issuer (VisiGrid).
- **Headless mode (`NewHeadless`)**: the app serves its own sign-in, signup,
  two-step and password pages and verifies them with Grid's trusted-app
  account API, so a person never leaves the app's site.

Both modes share the same guarantees:

- The browser never sees a token. Tokens, PKCE verifiers, nonces and
  return paths stay on the server. The browser holds host-only, HttpOnly
  cookies.
- It knows an identity as `(Issuer, Subject)`. What that identity may open
  (documents, rooms, calendars, invitations) is the app's business, through
  `Hooks`. Both modes produce the exact same `(Issuer, Subject)` for an
  account.
- The base package needs only the standard library,
  [go-oidc](https://github.com/coreos/go-oidc) and
  [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2). PostgreSQL persistence
  lives in the separate `pgstore` subpackage so apps that do not use it
  never build `pgx`.

```go
auth, err := webauth.New(ctx, webauth.Config{
	Issuer:       issuerURL, // compared exactly
	ClientID:     os.Getenv("APP_OIDC_CLIENT_ID"),
	ClientSecret: os.Getenv("APP_OIDC_CLIENT_SECRET"),
	PublicOrigin: "https://app.example", // the callback is this + /auth/callback
	Production:   true,
}, webauth.Hooks{
	AfterSignIn:  func(s *webauth.Session, intent, returnPath string) string { return returnPath },
	SessionEnded: func(s *webauth.Session) {},
})
defer auth.Close()
mux := http.NewServeMux()
auth.Routes(mux) // /auth/login, /auth/signup, /auth/callback, /api/auth/session, /api/auth/logout
mux.HandleFunc("GET /api/things", func(w http.ResponseWriter, r *http.Request) {
	s, ok := auth.Current(r)
	if !ok { /* 401 */ }
	_ = s.Identity // key on (Issuer, Subject), never on Email
})
```

Unsafe requests from the app's own pages should check `auth.SameOrigin(r)`.
Long-lived responses (server-sent events) should check `auth.Valid(s.ID)`
before each write, so they stop on logout or expiry. Call `auth.Close()` on
shutdown to stop the hourly expired-session sweep.

## The issuer's profile (redirect mode)

The issuer must offer discovery at `/.well-known/openid-configuration`;
the authorization code flow with `client_secret_basic` at the token endpoint;
S256 PKCE; `iss` on the authorization response (RFC 9207), equal to the
issuer exactly; and an ID token signed with a published key, carrying `sub`,
`iat`, `nonce`, `email` and `email_verified` as the JSON boolean `true`.
`/auth/login` and `/auth/signup` read the return path from `return` or
`return_to` (checked with `SafeReturn`); `/auth/signup` (and `BeginLogin` with
`signup: true`) adds `screen_hint=signup`.

Both `New` and `NewHeadless` refuse a production configuration that is not
https end to end, and a development one whose origin is not http on a
loopback address.

### Quick check in redirect mode (`Config.QuickCheck`)

With `Config.QuickCheck: true` (off by default), a redirect-mode app can
silently pick up an existing suite session on signed-out pages before showing
a sign-in prompt:

```go
if _, ok := auth.Current(r); !ok {
	if auth.QuickCheck(w, r, r.URL.RequestURI()) {
		return
	}
	serveSignInPrompt(w, r)
	return
}
```

- `(*Auth).QuickCheck(w, r, returnPath)` sends the browser once to the issuer
  with `prompt=none` and sets the `<prefix>_checked` cookie (600 seconds,
  `__Host-` in production), returning `true`. When `Config.QuickCheck` is off,
  `r` is not a `GET`, the browser is already signed in, `<prefix>_checked` is
  present, or too many sign-ins are in progress, it returns `false` without
  writing anything.
- `/auth/callback` finishes a quick check: on success it starts a session, runs
  `Hooks.AfterSignIn`, and redirects to the safe return path. On
  `login_required` (not logged) or any other failure (logged), it returns the
  browser to the safe original `returnPath` signed out, with no error page, and
  `<prefix>_checked` prevents a second check within 600 seconds.
- `POST /api/auth/logout` returns `204` and sets `<prefix>_checked` (600 s) so
  a reload stays signed out instead of signing straight back in.

## Headless sign-in

Use `NewHeadless` when the app should host its own sign-in, signup, two-step
and password-reset pages instead of redirecting to Grid:

```go
auth, err := webauth.NewHeadless(ctx, webauth.Config{
	Issuer:       "https://app.visigrid.app",
	ClientID:     os.Getenv("APP_OIDC_CLIENT_ID"),
	ClientSecret: os.Getenv("APP_OIDC_CLIENT_SECRET"),
	PublicOrigin: "https://app.example",
	Production:   true,
	Sessions:     store, // optional; nil keeps sessions in memory
}, webauth.HeadlessConfig{
	Product:          "VisiWrite",
	TurnstileSiteKey: os.Getenv("TURNSTILE_SITE_KEY"), // empty disables Turnstile
	SignupMessage:    "One account works across the suite.",
}, webauth.Hooks{
	AfterSignIn:  func(s *webauth.Session, intent, returnPath string) string { return returnPath },
	SessionEnded: func(s *webauth.Session) {},
})
defer auth.Close()
if err := auth.CheckAccountAPI(ctx); err != nil {
	return err
}
auth.Routes(mux)
```

`HeadlessConfig` fields:

| Field | Default | |
|---|---|---|
| `Product` | required | the app's name shown on every page and message |
| `AccountAPI` | `Config.Issuer` | base URL for Grid's `/api/apps/auth/*` and `/api/auth/verify/{token}` |
| `TurnstileSiteKey` | empty (off) | public site key for Cloudflare Turnstile on human-checked forms (`login`, `signup`, `resend`, `forgot`) |
| `Stylesheet` | `/auth/account.css` | app-relative URL of a custom stylesheet; empty serves the package's neutral stylesheet |
| `SignupMessage` | empty | optional line shown under "Create your account" |

`NewHeadless` makes no OIDC discovery request. `(*Auth).Routes(mux)` mounts:

- `GET`/`POST /auth/login` (`Login`)
- `GET`/`POST /auth/signup` (`HandleSignup`)
- `GET`/`POST /auth/mfa` (`HandleMFA`) — two-step challenge held in `<prefix>_mfa` (300 s, cleared on success)
- `GET`/`POST /auth/resend` (`HandleResend`)
- `GET`/`POST /auth/forgot` (`HandleForgot`)
- `GET`/`POST /auth/reset` (`HandleReset`)
- `GET /auth/verify` (`HandleVerify`) — confirms with Grid and redirects to `/auth/login?confirmed=1` on success, or renders a 400 page with the sign-in form for malformed or rejected tokens
- `GET /auth/callback` (`HandleCallback`) — redirects to `/auth/login`
- `GET /auth/account.css` (`HandleStylesheet`) — cacheable neutral stylesheet
- `GET /api/auth/session` (`HandleSession`) and `POST /api/auth/logout` (`HandleLogout`) — unchanged

Every POST must pass `SameOrigin` (403 otherwise, without calling Grid) and
is capped at 16 KiB (413 over it). Return paths are read from `return` or
`return_to`, carried through every form, checked with `SafeReturn`, and
passed to `Hooks.AfterSignIn`.

### Suite sign-in (`HeadlessConfig.SuiteSignIn`)

With `SuiteSignIn: true`, a headless app shares one sign-in with the rest of
the suite through the issuer. The protocol is in Grid's
`docs/suite-sign-in.md`. The setting is off by default, and nothing changes
until it is set.

- **Quick check.** `GET /auth/login` first asks the issuer, with
  `prompt=none`, whether the browser is signed in there. If it is, the person
  is signed in here with no form and lands on `return`. If not, the
  sign-in page shows. A cookie (`<prefix>_checked`, 10 minutes) keeps a
  browser from being checked twice in a row.
- **Hand-off.** A sign-in on these pages, including after two-step or a
  confirmed email, is passed on to the issuer: issuer `/oidc/handoff`,
  then `GET /auth/handoff` here, then issuer `/oidc/handoff/finish`, then
  `return`. The issuer's ticket only works in the browser that signed in.
  If any step fails, the browser still lands on `return`, signed in here.
- **Sign-out.** `POST /api/auth/logout` answers `200 {"signOut": url}`
  instead of `204`. The page should then send the browser to `url`, the
  issuer page that ends the suite session and returns to the app's `/`.
  Until it does, this browser isn't quick-checked again for 10 minutes.

It needs:

- `Auth.Callback()` (`<origin>/auth/callback`) registered as a redirect URI
  of the client in Grid. The quick check uses the ordinary code flow.
- The issuer's discovery reachable at startup. `NewHeadless` fetches it,
  as `New` does.

## Sign-out everywhere: back-channel logout (`Hooks.BackchannelLogout`)

When a sign-in ends at the issuer (a browser signs out of Grid or any suite
app, or the account's password, two-step or passkeys change), Grid tells
every app with OpenID Connect Back-Channel Logout 1.0. The protocol is in
Grid's `docs/oidc-issuer.md`, "Sign-out: back-channel logout". Set
`Hooks.BackchannelLogout` and webauth serves `POST /auth/backchannel-logout`:

```go
hooks.BackchannelLogout = func(ctx context.Context, sub, sid string) error {
	_, err := store.EndSessions(ctx, cfg.Issuer, sub, sid) // MemoryStore and pgstore have it
	return err
}
```

- The endpoint takes the form field `logout_token`, with no cookie and no
  CSRF token. It checks the RS256 signature against the issuer's published
  keys, `typ` `logout+jwt`, `iss`, `aud`, `iat` and `exp`, the
  back-channel logout event, no `nonce`, a `sub` or a `sid`, and a `jti`
  not seen before. A bad token gets `400`. The hook ending the sessions
  gets `200`, and a hook error gets `500`, so Grid tries again.
- With `sid`, end the sessions whose `Identity.SID` is `sid`; without it,
  every session of `sub`. `webauth.EndsSession` is that rule.
- `Identity.SID` is the ID token's `sid`, so a session store must keep it
  (pgstore's `Migrate` adds the column). A sign-in on a headless app's own
  pages has no ID token and so no `sid`; only the no-`sid` notices reach it.
- `NewHeadless` fetches discovery when the hook is set, for the keys.
- Register `<origin>/auth/backchannel-logout` with Grid as the client's
  back-channel logout address (`task oidc_client_set_backchannel_logout_uri`).

### What Grid and Cloudflare need for headless mode

1. **Grid `settings.trusted_apps`**: list the app's OIDC `ClientID` in
   `settings.trusted_apps`. Without it Grid refuses `/api/apps/auth/*` with
   `401` — the same status it returns for a wrong password — so every sign-in
   would look like a wrong password. Call `auth.CheckAccountAPI(ctx)` at
   startup and refuse to start (or report unhealthy) on error, because sign-in
   cannot work until Grid lists the client with matching credentials.
2. **Cloudflare Turnstile**: add the app's hostname (for example
   `app.visiwrite.app`) to the suite Turnstile widget's allowed hostnames
   whenever `TurnstileSiteKey` is set.
3. **Grid `settings.mail_brands` (optional)**: add a mail brand entry for
   the client so verification and password-reset emails carry the app's
   product name and link back to `https://<app>/auth/verify` and
   `https://<app>/auth/reset`.

## Configuration

| Field | Default | |
|---|---|---|
| `SessionTTL` | 12 hours | |
| `TransactionTTL` | 10 minutes | how long a redirect sign-in may take |
| `HTTPClient` | 10 s timeout (`New`) / 20 s (`NewHeadless`) | reaches the issuer / account API |
| `CookiePrefix` | `visi` | cookies are `<prefix>_session`, `<prefix>_signin` (redirect), `<prefix>_checked` (quick check / suite sign-in) and `<prefix>_mfa` (headless), with `__Host-` in production. Browsers don't separate cookies by port, so apps sharing a development host need different prefixes. |
| `FailedPath` | `/?signin=failed` | where a failed redirect sign-in lands; the reason is logged, not shown |
| `Logf` | `log.Printf` | receives sign-in and store errors (never secrets) |
| `Sessions` | `NewMemoryStore()` | `SessionStore` for persisting sessions |
| `ValidCache` | 5 seconds | how long `Valid` caches a positive store lookup; `< 0` disables caching |
| `QuickCheck` | `false` | enables `(*Auth).QuickCheck` (`prompt=none`) and logout `_checked` cookie in redirect mode |

The `/api/auth/session` response is fixed as the suite's convention:

```json
{"signedIn": false, "login": "/auth/login", "signup": "/auth/signup"}
{"signedIn": true, "user": {"name": "…", "email": "…"}, "expiresAt": "2026-12-09T20:00:00Z"}
```

## Keeping sessions across restarts (`pgstore`)

By default `Config.Sessions` is `nil`, which uses `NewMemoryStore()` and
keeps sessions in memory (a restart signs everyone out). To keep sessions
in PostgreSQL, import the `pgstore` subpackage:

```go
import (
	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/pgstore"
)

store, err := pgstore.New(pool, "") // defaults to table "webauth_sessions"
if err != nil {
	return err
}
if err := store.Migrate(ctx); err != nil { // idempotent; or apply pgstore.Schema(table) in your own migrations
	return err
}

auth, err := webauth.NewHeadless(ctx, webauth.Config{
	// ...
	Sessions: store,
}, hcfg, hooks)
defer auth.Close()
```

- Only the hash of the session cookie (`Session.ID`), the identity and
  timestamps are stored — never the raw cookie value or any token.
- Sign-ins in progress (redirect mode's transactions) stay in memory.
- `Current` and `Valid` treat a store error as signed out and log it
  through `Logf`. `SessionEnded` runs only after a `Delete` that removed a
  session.
- `Valid` caches positive lookups for `Config.ValidCache` (default 5 s;
  negative turns caching off). A logout or session replacement on the same
  `Auth` clears its cache entry at once; another server sharing the same
  store may continue to honour a deleted session for up to `ValidCache`.
- An open `Auth` sweeps expired sessions hourly via `DeleteExpired`. Call
  `auth.Close()` to stop the sweep goroutine.

## Testing with the fixture issuer

`fixture` is a local stand-in for the issuer, for development and tests
only. It serves both the OIDC redirect endpoints (`login_hint=<name>` picks
a user without the page) and the headless account API
(`/api/apps/auth/{login,mfa,register,resend,forgot,reset}` and
`/api/auth/verify/{token}`), producing the same `Subject` in both modes.
`DefaultUsers` provides verified users with passwords, a two-step user with
a fixed code, and an unverified user. `SetFault` injects OIDC and headless
faults (wrong `iss`, wrong nonce, expired token, unverified email, bad
signature, captcha refusal, 429, 5xx, signups closed). See `webauth_test.go`
and `headless_test.go`.

## Licence

Apache License 2.0. See `LICENSE`.
