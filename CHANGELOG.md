# Changelog

## v0.5.1

### Changed

- **Suite hand-off keeps the issuer's `sid`.** Grid's hand-off answer
  (`POST /api/apps/auth/handoff`) now includes the `sid` the browser's issuer
  session will have (VisiGrid-api #165). `/auth/handoff` stores it on the
  session made by the sign-in on the app's own pages, so a sign-out of that
  browser anywhere in the suite sends a back-channel logout that ends it.
  Before, only no-`sid` notices (password, two-step or passkey changes)
  reached those sessions. A `sid` that is not a UUID is logged and ignored;
  an answer without one changes nothing.
- **Fixture issuer:** the hand-off answer carries a UUID `sid`, and spending
  the ticket gives the browser's suite session that `sid`. The `NoSID` fault
  leaves it out, as an older issuer does.

## v0.5.0

### Added

- **Back-channel logout (OpenID Connect Back-Channel Logout 1.0).**
  `(*Auth).HandleBackchannelLogout` serves `POST /auth/backchannel-logout`
  (`BackchannelLogoutPath`, added to `Routes`). The issuer posts a form with
  `logout_token`; the token is the credential, so no cookie or CSRF applies.
  The token must pass all of these checks:
  - a single RS256 signature from the issuer's discovered `jwks_uri`;
  - header `typ` `logout+jwt` or `application/logout+jwt` (any case);
  - `iss` is the issuer, and `aud` contains the client id;
  - `iat` and `exp` current, with 30 s leeway, and `iat` at most 10 minutes old;
  - the back-channel logout event is present as an object;
  - no `nonce`, and `sub` and/or `sid` present;
  - `jti` present and not seen before.

  With `sid` it ends the sessions from that issuer sign-in, limited to `sub`
  when the token gives both. Without `sid` it ends every session of `sub`.
  `Hooks.SessionEnded` runs for each ended session. The answers:
  - `200 no-store` when sessions were ended (or none matched);
  - `400` when the token fails verification;
  - `500` when ending the sessions fails; the `jti` is released so the issuer's retry is accepted;
  - `501` when the store can't end sessions by sign-in;
  - `503` when the replay cache (10,000 entries) is full.
- **`Session.SID`**: the ID token's `sid`, kept with each session made at
  `/auth/callback`.
- **`SessionEnder`**, an optional store interface with
  `EndSessions(ctx, issuer, subject, sid)`. `MemoryStore` and `pgstore`
  implement it. `(*Auth).EndSessionsFor(ctx, subject, sid)` does the same as
  a verified notice, for apps that learn of a sign-out another way.
- **`Config.SuiteSignOut`** (redirect mode, off by default):
  `POST /api/auth/logout` ends this app's session, then sends the browser to
  the issuer's `/oidc/signout`. A fetch gets `200 {"signOut": url}`; a plain
  form post gets `303` to it. `(*Auth).SuiteSignOutURL()` returns that address.
- **Fixture:**
  - ID tokens carry `sid`, with a `NoSID` fault to leave it out.
  - `LogoutToken(sub, sid, edit)` mints logout tokens, including broken ones for tests.
  - `SetBackchannelLogoutURI` makes `/oidc/signout` post a logout notice to the app, as Grid does.
  - `PostLogout`, `SuiteSID` and `LastSID` are new helpers.

### Changed

- `pgstore` adds a `sid text not null default ''` column, plus `(issuer, sid)`
  and `(issuer, subject)` indexes. `Migrate` upgrades a v0.4.0 table in place,
  and older sessions get an empty `sid`.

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
