// Package webauth is the suite's same-origin browser sign-in for a hosted
// app backend: an OpenID Connect relying party for one client of the
// suite's issuer (VisiGrid), and the opaque app session that follows it.
//
// It is app-neutral. It knows an identity as (issuer, subject) and keeps
// tokens, secrets, PKCE verifiers, nonces and return paths on the server.
// What an identity may open (rooms, documents, invitations) is the app's
// business, through Hooks.
//
// The profile it expects of the issuer: discovery at
// /.well-known/openid-configuration; the authorization code flow with
// client_secret_basic at the token endpoint, S256 PKCE, a nonce and a
// one-time state; the callback carries iss (RFC 9207), which must equal
// the issuer exactly; the ID token is signed with a published key and
// carries sub, iat and an email with email_verified set to the JSON
// boolean true. screen_hint=signup asks the issuer for its sign-up page.
// Discovery and the key set are fetched and verified with
// github.com/coreos/go-oidc.
package webauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Paths the package serves. The callback is registered with the issuer
// as PublicOrigin + CallbackPath, exactly.
const (
	LoginPath    = "/auth/login"
	SignupPath   = "/auth/signup"
	CallbackPath = "/auth/callback"
	SessionPath  = "/api/auth/session"
	LogoutPath   = "/api/auth/logout"
	// BackchannelLogoutPath is where the issuer posts logout tokens
	// (OpenID Connect Back-Channel Logout 1.0). Register
	// PublicOrigin + BackchannelLogoutPath with the issuer.
	BackchannelLogoutPath = "/auth/backchannel-logout"
)

// Where the browser goes by default when a sign-in fails. The reason is
// logged, not shown. Config.FailedPath changes it.
const FailedPath = "/?signin=failed"

// Config is one client of one issuer.
type Config struct {
	// Issuer is compared exactly: discovery, the callback's iss and the
	// ID token's iss must all be this string.
	Issuer       string
	ClientID     string
	ClientSecret string
	// PublicOrigin is the app's own origin, scheme://host[:port], as the
	// browser sees it. The callback is PublicOrigin + CallbackPath, and
	// unsafe requests must carry it as their Origin.
	PublicOrigin string
	// Production selects __Host- cookies with Secure, and requires https
	// for the origin and the issuer. Without it the origin must be an http
	// loopback address.
	Production bool

	SessionTTL     time.Duration // default 12 hours
	TransactionTTL time.Duration // default 10 minutes
	// HTTPClient reaches the issuer (discovery, keys, token). Default
	// http.DefaultClient with a 10 second timeout.
	HTTPClient *http.Client
	// Now is the clock, for tests. Default time.Now.
	Now func() time.Time

	// CookiePrefix names the two cookies: <prefix>_session and
	// <prefix>_signin, with __Host- in front in production. Default "visi".
	// Browsers do not separate cookies by port, so apps that share a host
	// in development (localhost:8090 and :8091) need different prefixes.
	CookiePrefix string
	// FailedPath is where the browser goes when a sign-in fails, an
	// app-relative path. Default FailedPath.
	FailedPath string
	// Logf receives why a sign-in failed. Default log.Printf.
	Logf func(format string, args ...any)

	// Sessions persists live sessions. Nil uses NewMemoryStore().
	Sessions SessionStore
	// ValidCache is how long Valid caches a positive lookup from Sessions.
	// Zero uses the default (5 seconds); a negative value disables caching.
	// A delete on this server clears its cache entry at once; another server
	// sharing the store may honour a deleted session for up to ValidCache.
	ValidCache time.Duration

	// QuickCheck enables silent prompt=none checks with the issuer in redirect
	// mode via (*Auth).QuickCheck, and sets the _checked cookie on logout so a
	// signed-out browser is not signed straight back in. Off by default.
	// Headless mode uses HeadlessConfig.SuiteSignIn instead.
	QuickCheck bool

	// SuiteSignOut makes signing out of this app sign out of the whole suite
	// in redirect mode. HandleLogout ends this app's session and then sends
	// the browser to the issuer's sign-out page (SuiteSignOutURL), which
	// ends the shared sign-in and notifies every other app by back-channel
	// logout: a plain form post gets a 303 there, and a fetch gets 200
	// {"signOut": "<url>"} to navigate to. Off by default (204).
	SuiteSignOut bool
}

// Identity is who signed in. Apps key on (Issuer, Subject) and must not
// link accounts by Email.
type Identity struct {
	Issuer  string
	Subject string
	Email   string
	Name    string
}

// Session is an app session: opaque to the browser, held here.
type Session struct {
	// ID is the server's handle for the session: a hash of the cookie
	// value, never the value itself.
	ID       string
	Identity Identity
	// SID is the issuer's sign-in session (the ID token's sid claim), so
	// a back-channel logout for that sign-in can end this session. Empty
	// when the issuer sent none or the session predates v0.5.0.
	SID     string
	Created time.Time
	Expires time.Time
}

// Hooks are the app's part of sign-in.
type Hooks struct {
	// AfterSignIn runs once a callback has produced a session. intent is
	// what BeginLogin was given, kept server-side; returnPath is the safe
	// app-relative path the sign-in started from. It returns where the
	// browser goes next (app-relative).
	AfterSignIn func(s *Session, intent, returnPath string) string
	// SessionEnded runs after a session is gone (logout, replaced). Use it
	// to close anything opened under it. Expiry is noticed by Valid.
	SessionEnded func(s *Session)
}

type transaction struct {
	browser    [32]byte // hash of the browser-binding cookie
	verifier   string
	nonce      string
	returnPath string
	intent     string
	silent     bool // a quick check (prompt=none)
	expires    time.Time
}

type validEntry struct {
	validUntil time.Time
	sessionExp time.Time
}

// Auth is the relying party (or headless account handler) and session manager.
// Call Close when shutting down to stop the background expired-session sweep.
type Auth struct {
	cfg      Config
	hooks    Hooks
	headless *HeadlessConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	ctx      context.Context
	// logoutKeys verifies back-channel logout tokens: the issuer's jwks_uri.
	logoutKeys *oidc.RemoteKeySet

	jtiMu sync.Mutex
	jtis  map[string]time.Time // logout token jti -> when it may be forgotten

	sessions SessionStore
	validTTL time.Duration

	mu         sync.Mutex
	pending    map[string]*transaction // by state
	validCache map[string]validEntry   // by session ID
	validGen   uint64

	closeOnce sync.Once
	stopCh    chan struct{}
	sweepDone chan struct{}
	sweepCtx  context.Context
	sweepStop context.CancelFunc
}

const (
	defaultValidCache = 5 * time.Second
	sweepInterval     = time.Hour
	// A quick check runs at most once per browser in this window, so a
	// signed-out browser is never bounced to the issuer in a loop.
	checkCookieTTL = 600
)

// Limits on what an unauthenticated browser can make the server hold.
const (
	maxPendingPerBrowser = 16
	maxPending           = 10000
)

func validateConfig(cfg Config) (Config, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.PublicOrigin == "" {
		return cfg, errors.New("webauth: issuer, client id, client secret and public origin are required")
	}
	origin, err := url.Parse(cfg.PublicOrigin)
	if err != nil || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.User != nil {
		return cfg, fmt.Errorf("webauth: public origin %q is not scheme://host[:port]", cfg.PublicOrigin)
	}
	if cfg.Production {
		if origin.Scheme != "https" || !strings.HasPrefix(cfg.Issuer, "https://") {
			return cfg, errors.New("webauth: production needs an https origin and an https issuer")
		}
	} else if origin.Scheme != "http" || !loopbackHost(origin.Hostname()) {
		return cfg, fmt.Errorf("webauth: outside production the origin must be http on a loopback address, not %q", cfg.PublicOrigin)
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.TransactionTTL == 0 {
		cfg.TransactionTTL = 10 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CookiePrefix == "" {
		cfg.CookiePrefix = "visi"
	} else if !cookieToken(cfg.CookiePrefix) {
		return cfg, fmt.Errorf("webauth: cookie prefix %q may only hold letters, digits, '-' and '_'", cfg.CookiePrefix)
	}
	if cfg.FailedPath == "" {
		cfg.FailedPath = FailedPath
	} else if SafeReturn(cfg.FailedPath) != cfg.FailedPath {
		return cfg, fmt.Errorf("webauth: failed path %q is not an app-relative path", cfg.FailedPath)
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	return cfg, nil
}

func newBaseAuth(cfg Config, hooks Hooks) *Auth {
	store := cfg.Sessions
	if store == nil {
		store = newMemoryStore(cfg.Now)
	}
	validTTL := cfg.ValidCache
	if validTTL == 0 {
		validTTL = defaultValidCache
	} else if validTTL < 0 {
		validTTL = 0
	}
	sweepCtx, sweepStop := context.WithCancel(context.Background())
	a := &Auth{
		cfg:        cfg,
		hooks:      hooks,
		sessions:   store,
		validTTL:   validTTL,
		pending:    make(map[string]*transaction),
		validCache: make(map[string]validEntry),
		jtis:       make(map[string]time.Time),
		stopCh:     make(chan struct{}),
		sweepDone:  make(chan struct{}),
		sweepCtx:   sweepCtx,
		sweepStop:  sweepStop,
	}
	a.startSweeper()
	return a
}

func (a *Auth) startSweeper() {
	go func() {
		defer close(a.sweepDone)
		ticker := time.NewTicker(sweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-a.stopCh:
				return
			case <-ticker.C:
				now := a.cfg.Now()
				a.mu.Lock()
				a.sweepLocked(now)
				a.mu.Unlock()
				ctx, cancel := context.WithTimeout(a.sweepCtx, 30*time.Second)
				err := a.sessions.DeleteExpired(ctx, now)
				cancel()
				if err != nil && a.sweepCtx.Err() == nil {
					a.cfg.Logf("webauth: session sweep failed: %v", err)
				}
			}
		}
	}()
}

// Close stops the background expired-session sweep. It is safe to call more
// than once and on an Auth whose sweep timer never started.
func (a *Auth) Close() {
	if a == nil {
		return
	}
	a.closeOnce.Do(func() {
		if a.sweepStop != nil {
			a.sweepStop()
		}
		if a.stopCh != nil {
			close(a.stopCh)
		}
	})
	if a.sweepDone != nil {
		<-a.sweepDone
	}
}

// New fetches the issuer's discovery document and checks the
// configuration. It refuses a production configuration that is not
// https end to end, and a development one that is not loopback.
func New(ctx context.Context, cfg Config, hooks Hooks) (*Auth, error) {
	cfg, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	a := newBaseAuth(cfg, hooks)
	if err := a.discover(ctx); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

// discover fetches the issuer's discovery document and sets up the code
// flow: the redirect mode's sign-in, and the suite quick check in headless
// mode.
func (a *Auth) discover(ctx context.Context) error {
	cfg := a.cfg
	ctx = oidc.ClientContext(ctx, cfg.HTTPClient)
	// NewProvider refuses a discovery document whose issuer is not
	// exactly cfg.Issuer.
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return fmt.Errorf("webauth: discovery: %w", err)
	}
	var meta struct {
		Methods []string `json:"code_challenge_methods_supported"`
		Auth    []string `json:"token_endpoint_auth_methods_supported"`
		JWKS    string   `json:"jwks_uri"`
	}
	if err := provider.Claims(&meta); err != nil {
		return fmt.Errorf("webauth: discovery: %w", err)
	}
	if !contains(meta.Methods, "S256") {
		return errors.New("webauth: the issuer does not offer S256 PKCE")
	}
	if len(meta.Auth) > 0 && !contains(meta.Auth, "client_secret_basic") {
		return errors.New("webauth: the issuer does not offer client_secret_basic")
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader // client_secret_basic, never the body
	a.oauth = oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     endpoint,
		RedirectURL:  cfg.PublicOrigin + CallbackPath,
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	a.verifier = provider.VerifierContext(ctx, &oidc.Config{ClientID: cfg.ClientID, Now: cfg.Now})
	if meta.JWKS != "" {
		a.logoutKeys = oidc.NewRemoteKeySet(ctx, meta.JWKS)
	}
	a.ctx = ctx
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func cookieToken(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return len(s) <= 64
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Callback is the redirect URI to register with the issuer.
func (a *Auth) Callback() string { return a.cfg.PublicOrigin + CallbackPath }

func (a *Auth) cookie(suffix string) string {
	if a.cfg.Production {
		return "__Host-" + a.cfg.CookiePrefix + suffix
	}
	return a.cfg.CookiePrefix + suffix
}

func (a *Auth) sessionCookie() string { return a.cookie("_session") }

func (a *Auth) browserCookie() string { return a.cookie("_signin") }

func (a *Auth) checkCookie() string { return a.cookie("_checked") }

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func returnParam(v url.Values) string {
	if s := v.Get("return"); s != "" {
		return SafeReturn(s)
	}
	return SafeReturn(v.Get("return_to"))
}

// setCookie writes a host-only cookie: no Domain, Path /, HttpOnly,
// SameSite=Lax (the issuer's redirect back is a top-level GET), and
// Secure in production.
func (a *Auth) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   a.cfg.Production,
		SameSite: http.SameSiteLaxMode,
	})
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func sessionID(token string) string {
	d := digest("session:" + token)
	return base64.RawURLEncoding.EncodeToString(d[:])
}

// NoStore marks a response as never to be cached or stored.
func NoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// SafeReturn is path if it is an app-relative path, and "/" otherwise:
// no scheme, no host, no protocol-relative or backslash tricks, no
// control characters, not too long.
func SafeReturn(path string) string {
	if path == "" || len(path) > 1024 || path[0] != '/' {
		return "/"
	}
	if strings.HasPrefix(path, "//") || strings.HasPrefix(path, "/\\") || strings.ContainsRune(path, '\\') {
		return "/"
	}
	for _, c := range path {
		if c < 0x20 || c == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "/"
	}
	return path
}

// SameOrigin reports whether an unsafe request comes from the app's own
// pages: its Origin header is exactly the public origin. A request with
// no Origin is refused; browsers send one on every fetch POST.
func (a *Auth) SameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || o != a.cfg.PublicOrigin {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	return true
}

// Login starts a sign-in (GET /auth/login and /auth/signup in redirect mode;
// GET and POST /auth/login in headless mode).
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if a.headless != nil {
		if r.URL.Path == SignupPath {
			a.HandleSignup(w, r)
			return
		}
		a.handleHeadlessLogin(w, r)
		return
	}
	NoStore(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.BeginLogin(w, r, returnParam(r.URL.Query()), "", r.URL.Path == SignupPath)
}

// BeginLogin sends the browser to the issuer. returnPath is made safe
// and, with intent, kept on the server under a new one-time state. The
// browser is bound to the transaction by a cookie, so the callback must
// arrive in the same browser; one browser may have several sign-ins in
// flight, one per tab.
func (a *Auth) BeginLogin(w http.ResponseWriter, r *http.Request, returnPath, intent string, signup bool) {
	a.beginLogin(w, r, returnPath, intent, signup, false)
}

// QuickCheck asks the issuer quietly (prompt=none) whether the browser is
// already signed in there, once per 600 seconds. Call it on a signed-out
// GET page before rendering a sign-in prompt.
//
// It returns true when it has written a redirect to the issuer; the caller
// should then return without writing a response. It returns false without
// writing anything when Config.QuickCheck is off, when this Auth is in
// headless mode, when r is not a GET, when the browser already has a live
// session, when the _checked cookie is already present, or when too many
// sign-ins are already in progress.
func (a *Auth) QuickCheck(w http.ResponseWriter, r *http.Request, returnPath string) bool {
	if !a.cfg.QuickCheck || a.headless != nil || r.Method != http.MethodGet {
		return false
	}
	if cookieValue(r, a.checkCookie()) != "" {
		return false
	}
	if _, ok := a.Current(r); ok {
		return false
	}
	return a.beginLogin(w, r, returnPath, "", false, true)
}

// beginLogin is BeginLogin; silent asks the issuer with prompt=none whether
// the browser is already signed in there (the suite quick check).
func (a *Auth) beginLogin(w http.ResponseWriter, r *http.Request, returnPath, intent string, signup, silent bool) bool {
	browser := ""
	if c, err := r.Cookie(a.browserCookie()); err == nil && len(c.Value) == 43 {
		browser = c.Value
	} else {
		browser = random(32)
	}
	now := a.cfg.Now()
	t := &transaction{
		browser:    digest(browser),
		verifier:   oauth2.GenerateVerifier(),
		nonce:      random(32),
		returnPath: SafeReturn(returnPath),
		intent:     intent,
		silent:     silent,
		expires:    now.Add(a.cfg.TransactionTTL),
	}
	state := random(32)
	a.mu.Lock()
	a.sweepLocked(now)
	mine := 0
	for _, p := range a.pending {
		if p.browser == t.browser {
			mine++
		}
	}
	if mine >= maxPendingPerBrowser || len(a.pending) >= maxPending {
		a.mu.Unlock()
		if silent && a.headless == nil {
			return false
		}
		NoStore(w)
		http.Error(w, "too many sign-ins in progress", http.StatusTooManyRequests)
		return false
	}
	a.pending[state] = t
	a.mu.Unlock()

	NoStore(w)
	if silent {
		a.setCookie(w, a.checkCookie(), "1", checkCookieTTL)
	}
	a.setCookie(w, a.browserCookie(), browser, int(a.cfg.TransactionTTL/time.Second))
	opts := []oauth2.AuthCodeOption{oidc.Nonce(t.nonce), oauth2.S256ChallengeOption(t.verifier)}
	if signup {
		opts = append(opts, oauth2.SetAuthURLParam("screen_hint", "signup"))
	}
	if silent {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "none"))
	}
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, opts...), http.StatusSeeOther)
	return true
}

func (a *Auth) sweepLocked(now time.Time) {
	for k, t := range a.pending {
		if !now.Before(t.expires) {
			delete(a.pending, k)
		}
	}
	for k, e := range a.validCache {
		if !now.Before(e.validUntil) || !now.Before(e.sessionExp) {
			delete(a.validCache, k)
		}
	}
}

func (a *Auth) invalidateValid(id string) {
	a.mu.Lock()
	delete(a.validCache, id)
	a.validGen++
	a.mu.Unlock()
}

// failure is why a callback did not sign anyone in. It is logged; the
// browser only learns that it failed.
type failure string

func (a *Auth) fail(w http.ResponseWriter, r *http.Request, why failure) {
	a.cfg.Logf("webauth: sign-in failed: %s", why)
	http.Redirect(w, r, a.cfg.FailedPath, http.StatusSeeOther)
}

// failCheck ends a quick check that did not sign anyone in: in headless
// mode the person gets the app's own sign-in page, and in redirect mode
// they return to the original page signed out. The check cookie keeps the
// browser from checking again. login_required is the ordinary answer for a
// signed-out browser and is not logged.
func (a *Auth) failCheck(w http.ResponseWriter, r *http.Request, returnPath string, why failure) {
	if why != "the issuer answered login_required" {
		a.cfg.Logf("webauth: quick check failed: %s", why)
	}
	ret := SafeReturn(returnPath)
	if a.headless != nil {
		http.Redirect(w, r, withReturn(LoginPath, ret), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// HandleCallback is GET /auth/callback. In headless mode it redirects to
// /auth/login, unless suite sign-in is on: then it finishes quick checks.
func (a *Auth) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if a.headless != nil && !a.headless.SuiteSignIn {
		if r.Method == http.MethodPost && !a.SameOrigin(r) {
			http.Error(w, "Same-origin POST required", http.StatusForbidden)
			return
		}
		NoStore(w)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.Redirect(w, r, LoginPath, http.StatusSeeOther)
		return
	}
	NoStore(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	fail := a.fail
	if a.headless != nil {
		// Only quick checks come back here in headless mode; an unknown one
		// still lands on the sign-in page.
		fail = func(w http.ResponseWriter, r *http.Request, why failure) { a.failCheck(w, r, "/", why) }
	}
	state := q.Get("state")
	if state == "" || len(q["state"]) != 1 {
		fail(w, r, "no state")
		return
	}
	// One-time: once the matching browser claims the transaction it is gone
	// whatever happens next. Unbound callbacks never learn t.returnPath or
	// consume another browser's in-flight sign-in.
	now := a.cfg.Now()
	c, cookieErr := r.Cookie(a.browserCookie())
	a.mu.Lock()
	t := a.pending[state]
	bound := t != nil && cookieErr == nil && c.Value != ""
	if bound {
		b := digest(c.Value)
		bound = subtle.ConstantTimeCompare(b[:], t.browser[:]) == 1
	}
	if bound {
		delete(a.pending, state)
	}
	a.mu.Unlock()
	if t == nil {
		fail(w, r, "unknown or used state")
		return
	}
	if cookieErr != nil {
		fail(w, r, "no browser binding")
		return
	}
	if !bound {
		fail(w, r, "the state belongs to another browser")
		return
	}
	if t.silent {
		returnPath := t.returnPath
		fail = func(w http.ResponseWriter, r *http.Request, why failure) { a.failCheck(w, r, returnPath, why) }
	}
	if !now.Before(t.expires) {
		fail(w, r, "the sign-in took too long")
		return
	}
	if len(q["iss"]) != 1 || q.Get("iss") != a.cfg.Issuer {
		fail(w, r, "the callback's iss is missing or is not the issuer")
		return
	}
	if e := q.Get("error"); e != "" {
		fail(w, r, failure("the issuer answered "+sanitize(e)))
		return
	}
	code := q.Get("code")
	if code == "" || len(q["code"]) != 1 {
		fail(w, r, "no code")
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	token, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(t.verifier))
	if err != nil {
		fail(w, r, failure("the code exchange failed: "+sanitize(err.Error())))
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		fail(w, r, "no ID token")
		return
	}
	// Signature against the issuer's published keys, iss, aud and exp.
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		fail(w, r, failure("the ID token did not verify: "+sanitize(err.Error())))
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(t.nonce)) != 1 {
		fail(w, r, "the ID token's nonce is not this sign-in's")
		return
	}
	if idt.IssuedAt.IsZero() || idt.IssuedAt.After(now.Add(time.Minute)) {
		fail(w, r, "the ID token's iat is missing or in the future")
		return
	}
	var claims struct {
		Subject       string          `json:"sub"`
		Email         string          `json:"email"`
		EmailVerified json.RawMessage `json:"email_verified"`
		Name          string          `json:"name"`
		SID           string          `json:"sid"`
	}
	if err := idt.Claims(&claims); err != nil {
		fail(w, r, "the ID token's claims are unreadable")
		return
	}
	if claims.Subject == "" || claims.Email == "" {
		fail(w, r, "the ID token has no sub or no email")
		return
	}
	// email_verified must be the JSON boolean true: not "true", not absent.
	if string(claims.EmailVerified) != "true" {
		fail(w, r, "the email is not verified")
		return
	}
	s, err := a.startSession(w, r, Identity{Issuer: idt.Issuer, Subject: claims.Subject, Email: claims.Email, Name: claims.Name}, claims.SID)
	if err != nil {
		fail(w, r, "could not save session")
		return
	}
	next := t.returnPath
	if a.hooks.AfterSignIn != nil {
		next = SafeReturn(a.hooks.AfterSignIn(s, t.intent, t.returnPath))
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func sanitize(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// startSession issues a fresh session and drops any the browser had, so a
// session ID chosen before sign-in never becomes a signed-in one.
func (a *Auth) startSession(w http.ResponseWriter, r *http.Request, id Identity, sid string) (*Session, error) {
	token := random(32)
	now := a.cfg.Now()
	s := &Session{ID: sessionID(token), Identity: id, SID: sid, Created: now, Expires: now.Add(a.cfg.SessionTTL)}
	var old *Session
	if c, err := r.Cookie(a.sessionCookie()); err == nil && c.Value != "" {
		oldID := sessionID(c.Value)
		a.invalidateValid(oldID)
		deleted, err := a.sessions.Delete(r.Context(), oldID)
		if err != nil {
			a.cfg.Logf("webauth: session delete failed: %v", err)
		} else {
			old = deleted
		}
	}
	if err := a.sessions.Put(r.Context(), s); err != nil {
		a.cfg.Logf("webauth: session save failed: %v", err)
		if old != nil && a.hooks.SessionEnded != nil {
			a.hooks.SessionEnded(old)
		}
		return nil, err
	}
	if old != nil && a.hooks.SessionEnded != nil {
		a.hooks.SessionEnded(old)
	}
	a.setCookie(w, a.sessionCookie(), token, int(a.cfg.SessionTTL/time.Second))
	return s, nil
}

// Current is the request's live session. Store errors are logged and treated
// as signed out.
func (a *Auth) Current(r *http.Request) (*Session, bool) {
	c, err := r.Cookie(a.sessionCookie())
	if err != nil || c.Value == "" {
		return nil, false
	}
	id := sessionID(c.Value)
	s, err := a.sessions.Get(r.Context(), id)
	if err != nil {
		a.cfg.Logf("webauth: session lookup failed: %v", err)
		return nil, false
	}
	if s == nil || !a.cfg.Now().Before(s.Expires) {
		return nil, false
	}
	return s, true
}

// Valid reports whether a session is still live: not logged out, not
// replaced, not expired. Long-lived responses check it before each write.
// Positive answers are cached for Config.ValidCache (default 5 seconds); a
// delete on this Auth clears the entry at once, while another server sharing
// the SessionStore may honour a deleted session for up to ValidCache.
func (a *Auth) Valid(id string) bool {
	if id == "" {
		return false
	}
	now := a.cfg.Now()
	a.mu.Lock()
	if a.validTTL > 0 {
		if e, ok := a.validCache[id]; ok {
			if now.Before(e.validUntil) && now.Before(e.sessionExp) {
				a.mu.Unlock()
				return true
			}
			delete(a.validCache, id)
		}
	}
	gen := a.validGen
	a.mu.Unlock()

	baseCtx := a.sweepCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
	s, err := a.sessions.Get(ctx, id)
	cancel()
	if err != nil {
		a.cfg.Logf("webauth: session lookup failed: %v", err)
		return false
	}
	if s == nil || !now.Before(s.Expires) {
		return false
	}
	if a.validTTL > 0 {
		until := now.Add(a.validTTL)
		if s.Expires.Before(until) {
			until = s.Expires
		}
		a.mu.Lock()
		if a.validGen == gen {
			a.validCache[id] = validEntry{validUntil: until, sessionExp: s.Expires}
		}
		a.mu.Unlock()
	}
	return true
}

// HandleSession is GET /api/auth/session.
func (a *Auth) HandleSession(w http.ResponseWriter, r *http.Request) {
	NoStore(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s, ok := a.Current(r)
	if !ok {
		WriteJSON(w, http.StatusOK, map[string]any{"signedIn": false, "login": LoginPath, "signup": SignupPath})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"signedIn":  true,
		"user":      map[string]string{"name": s.Identity.Name, "email": s.Identity.Email},
		"expiresAt": s.Expires.UTC().Format(time.RFC3339),
	})
}

// HandleLogout is POST /api/auth/logout.
func (a *Auth) HandleLogout(w http.ResponseWriter, r *http.Request) {
	NoStore(w)
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.SameOrigin(r) {
		WriteJSON(w, http.StatusForbidden, map[string]string{"error": "Forbidden_Origin"})
		return
	}
	var s *Session
	if c, err := r.Cookie(a.sessionCookie()); err == nil && c.Value != "" {
		id := sessionID(c.Value)
		a.invalidateValid(id)
		deleted, err := a.sessions.Delete(r.Context(), id)
		if err != nil {
			a.cfg.Logf("webauth: session delete failed: %v", err)
		} else {
			s = deleted
		}
	}
	a.setCookie(w, a.sessionCookie(), "", -1)
	if s != nil && a.hooks.SessionEnded != nil {
		a.hooks.SessionEnded(s)
	}
	if a.headless != nil && a.headless.SuiteSignIn {
		// The suite session is still signed in: no quick check for a while,
		// so this browser is not signed straight back in, and the page is
		// told where to end the suite session too.
		a.setCookie(w, a.checkCookie(), "1", checkCookieTTL)
		WriteJSON(w, http.StatusOK, map[string]string{"signOut": a.suiteSignOut()})
		return
	}
	if a.headless == nil && a.cfg.SuiteSignOut {
		next := a.suiteSignOut()
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data" {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"signOut": next})
		return
	}
	if a.headless == nil && a.cfg.QuickCheck {
		// The suite session is still signed in: no quick check for a while,
		// so the next page shows signed out instead of signing straight back in.
		a.setCookie(w, a.checkCookie(), "1", checkCookieTTL)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Routes adds the auth routes to mux (six in redirect mode, including
// back-channel logout, plus the headless account routes when created with
// NewHeadless).
func (a *Auth) Routes(mux *http.ServeMux) {
	mux.HandleFunc(LoginPath, a.Login)
	mux.HandleFunc(BackchannelLogoutPath, a.HandleBackchannelLogout)
	if a.headless != nil {
		mux.HandleFunc(SignupPath, a.HandleSignup)
		mux.HandleFunc(MFAPath, a.HandleMFA)
		mux.HandleFunc(ResendPath, a.HandleResend)
		mux.HandleFunc(ForgotPath, a.HandleForgot)
		mux.HandleFunc(ResetPath, a.HandleReset)
		mux.HandleFunc(VerifyPath, a.HandleVerify)
		mux.HandleFunc(StylesheetPath, a.HandleStylesheet)
	} else {
		mux.HandleFunc(SignupPath, a.Login)
	}
	if a.headless != nil && a.headless.SuiteSignIn {
		mux.HandleFunc(HandoffPath, a.HandleHandoff)
	}
	mux.HandleFunc(CallbackPath, a.HandleCallback)
	mux.HandleFunc(SessionPath, a.HandleSession)
	mux.HandleFunc(LogoutPath, a.HandleLogout)
}

// WriteJSON writes v with a status, uncached.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	NoStore(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}
