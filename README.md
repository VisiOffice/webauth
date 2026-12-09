# webauth

Same-origin browser sign-in for a hosted app backend, shared by the Visi
apps. It is an OpenID Connect relying party for one client of the suite's
issuer, and the opaque app session that follows it.

- The browser never sees a token. Tokens, PKCE verifiers, nonces and
  return paths stay on the server. The browser holds two host-only,
  HttpOnly cookies: an opaque session handle and a sign-in binding.
- It knows an identity as (issuer, subject). What that identity may open
  (documents, rooms, calendars, invitations) is the app's business, through
  `Hooks`.
- It needs only the standard library,
  [go-oidc](https://github.com/coreos/go-oidc) and
  [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2).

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
before each write, so they stop on logout or expiry.

## The issuer's profile

The issuer must offer discovery at `/.well-known/openid-configuration`;
the authorization code flow with `client_secret_basic` at the token endpoint;
S256 PKCE; `iss` on the authorization response (RFC 9207), equal to the
issuer exactly; and an ID token signed with a published key, carrying `sub`,
`iat`, `nonce`, `email` and `email_verified` as the JSON boolean `true`.
`/auth/signup` adds `screen_hint=signup`.

`New` refuses a production configuration that is not https end to end, and
a development one whose origin is not http on a loopback address.

## Configuration

| Field | Default | |
|---|---|---|
| `SessionTTL` | 12 hours | |
| `TransactionTTL` | 10 minutes | how long a sign-in may take |
| `HTTPClient` | 10 s timeout | reaches the issuer |
| `CookiePrefix` | `visi` | cookies are `<prefix>_session` and `<prefix>_signin`, with `__Host-` in production. Browsers don't separate cookies by port, so apps sharing a development host need different prefixes. |
| `FailedPath` | `/?signin=failed` | where a failed sign-in lands; the reason is logged, not shown |
| `Logf` | `log.Printf` | receives why a sign-in failed |

The five route paths and the `/api/auth/session` response are fixed, as the
suite's convention:

```json
{"signedIn": false, "login": "/auth/login", "signup": "/auth/signup"}
{"signedIn": true, "user": {"name": "…", "email": "…"}, "expiresAt": "2026-12-09T20:00:00Z"}
```

## Testing with the fixture issuer

`fixture` is a local stand-in for the issuer, for development and tests
only. It has no passwords: its sign-in page lists its people, and
`login_hint=<name>` picks one without the page. `SetFault` makes it misbehave
in one chosen way (wrong `iss`, wrong nonce, expired token, unverified email,
bad signature and so on), for negative tests. See `webauth_test.go`.

## Sessions are held in memory

Sessions and sign-ins in progress live in memory, so a restart signs
everyone out. The plan for keeping sessions across restarts:

- A `SessionStore` interface in `Config`, with the in-memory map as the
  default:

  ```go
  type SessionStore interface {
  	Get(ctx context.Context, id string) (*Session, error)        // nil, nil when absent
  	Put(ctx context.Context, s *Session) error
  	Delete(ctx context.Context, id string) (*Session, error)     // the session it removed, if any
  	DeleteExpired(ctx context.Context, now time.Time) error
  }
  ```

- A session holds only the hash of its cookie, the identity and its times,
  with no tokens, so it is safe to keep in a database.
- Sign-ins in progress stay in memory. They last minutes, and a restart only
  means retrying a sign-in that was under way.
- `Current` and `Valid` would treat a store error as signed out, and log it.
  `SessionEnded` would run only after a successful `Delete`.
- `Valid` runs before every write of a long-lived response, so a store
  backed by a database wants a short read cache. A deleted session may then
  stay valid for up to the cache's lifetime on another server; on one server,
  `Delete` clears the cache at once.

## Licence

Apache License 2.0. See `LICENSE`.
