# Changelog

## v0.5.0

### Added

- **Back-channel logout (`Hooks.BackchannelLogout`,
  `(*Auth).HandleBackchannelLogout`, `BackchannelLogoutPath`)**: with the
  hook set, `POST /auth/backchannel-logout` verifies the issuer's logout
  token (OpenID Connect Back-Channel Logout 1.0) and asks the app to end the
  sessions of that `sid`, or of that `sub` when there is no `sid`. `400` for
  a bad or replayed token, `500` when the hook fails so the issuer retries.
  `NewHeadless` fetches discovery when the hook is set.
- **`Identity.SID`**: the ID token's `sid`, set on sessions from the code
  flow (redirect sign-in and the suite quick check), and from a headless
  sign-in reply if the account API ever includes one.
- **`MemoryStore.EndSessions`, `pgstore.Store.EndSessions` and
  `EndsSession`**: end the sessions a back-channel logout names.
- **Fixture issuer**: ID tokens carry `sid` (kept per suite browser);
  `LogoutClaims`, `SignLogoutToken` and `SignToken` make logout tokens.

### Changed

- `pgstore` stores `sid`. `Migrate` and `Schema` add the column and its
  indexes to an existing table (`ADD COLUMN IF NOT EXISTS`). An app with its
  own `SessionStore` must keep `Identity.SID` for `sid` logouts to find
  its sessions.

## v0.4.0

### Added

- **Quick check in redirect mode (`Config.QuickCheck`, `(*Auth).QuickCheck`)**,
  off by default. When enabled on an `Auth` created with `New`:
  - `(*Auth).QuickCheck(w, r, returnPath) bool` asks the issuer once with
    `prompt=none` on a signed-out `GET` using the `<prefix>_checked` cookie
    (600 s, `__Host-` in production), returning `true` if it wrote a redirect
    and `false` without writing anything otherwise.
  - `/auth/callback` finishes a quick check: `login_required` or any other
    failure redirects back to the original safe `returnPath` signed out, with
    no error page.
  - `POST /api/auth/logout` sets the `<prefix>_checked` cookie (600 s) so the
    next page stays signed out instead of signing straight back in.

### Changed

- Redirect mode's `Login` and `HandleSignup` now accept `return_to` as well as
  `return` (checked with `SafeReturn`), matching headless mode.
- `HandleCallback` verifies the browser-binding cookie before consuming an
  in-flight transaction, so a callback from another browser is refused without
  consuming the rightful browser's pending sign-in.
- Headless mode and v0.3.0's public API are unchanged.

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
