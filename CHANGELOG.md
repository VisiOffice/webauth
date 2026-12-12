# Changelog

## v0.3.0

### Added

- **Suite sign-in (`HeadlessConfig.SuiteSignIn`)**, off by default. Headless
  apps share one sign-in through the issuer:
  - a `prompt=none` quick check before the sign-in page;
  - a browser-bound hand-off of sign-ins made on the app's own pages (new
    route `HandoffPath`, `/auth/handoff`, and `(*Auth).HandleHandoff`);
  - an issuer sign-out URL returned by `POST /api/auth/logout`
    (`200 {"signOut"}` instead of `204`, only with the setting on).
- **Fixture issuer**: `prompt=none`, `/oidc/handoff`,
  `/api/apps/auth/handoff`, `/oidc/handoff/finish` and `/oidc/signout`, with
  `SignInSuite`, `SuiteUser`, `SuiteCookie` and `HandoffCookie`.

### Changed

- With `SuiteSignIn`, `/auth/callback` finishes quick checks in headless
  mode, and any failed check lands on the sign-in page. Without it, headless
  mode is unchanged.

## v0.2.0

### Added

- **Headless sign-in mode (`NewHeadless`, `HeadlessConfig`, `CheckAccountAPI`)**: server-rendered
  sign-in, signup, two-step MFA, resend, forgot-password, reset-password and
  email-verification pages backed by Grid's trusted-app account API
  (`/api/apps/auth/*` and `/api/auth/verify/{token}`), producing the exact same
  `(Issuer, Subject)` identity as `New`'s OIDC redirect flow.
- **Exported headless routes and handlers**: `MFAPath`, `ResendPath`,
  `ForgotPath`, `ResetPath`, `VerifyPath`, `StylesheetPath`, and
  `HandleSignup`, `HandleMFA`, `HandleResend`, `HandleForgot`, `HandleReset`,
  `HandleVerify`, `HandleStylesheet`, plus a neutral embedded `account.css`.
- **Pluggable session storage (`SessionStore`, `NewMemoryStore`)**:
  `Config.Sessions` persists sessions across restarts while keeping the
  in-memory store as the default.
- **PostgreSQL session store (`github.com/VisiOffice/webauth/pgstore`)**:
  `pgstore.New`, `(*Store).Migrate`, and `pgstore.Schema`, kept in a separate
  subpackage so apps that do not use it never build `pgx`.
- **Read cache for `Valid` and background session sweep**: `Config.ValidCache`
  (default 5 seconds; negative disables), hourly `DeleteExpired` sweep, and
  idempotent `(*Auth).Close()`.
- **Headless fixture support**: extended `fixture` with `/api/apps/auth/*`,
  `/api/auth/verify/{token}`, user passwords and MFA codes, `DefaultUsers`,
  `AddUser`, `AddResetToken`, `AddVerifyToken`, `AppCalls`, and headless
  faults (`CaptchaRequired`, `RateLimited`, `ServerError`, `SignupsClosed`).

### Compatibility

- `New`, its routes, cookies, hooks and `/api/auth/session` JSON are
  unchanged for apps upgrading from v0.1.0.
- `New` and `NewHeadless` now start an hourly sweep goroutine per `Auth`; call
  `Close` on shutdown (apps that never do keep one idle goroutine per `Auth`);
  expired in-memory sessions are now removed by that sweep and on lookup,
  rather than on each new sign-in.

## v0.1.0

- Initial release: same-origin OpenID Connect relying party (`New`), opaque
  in-memory sessions, `SafeReturn`, `SameOrigin`, and the local `fixture`
  issuer.
