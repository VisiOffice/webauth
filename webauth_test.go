package webauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
)

const (
	testClientID = "vgc_fixturewebauthtest00000"
	testSecret   = "fixture-client-secret-for-tests"
)

func testUsers() map[string]fixture.User {
	return map[string]fixture.User{
		"alice":   {Subject: "sub-alice-7f3a", Email: "alice@example.test", Name: "Alice Example", EmailVerified: true},
		"bob":     {Subject: "sub-bob-2c91", Email: "bob@example.test", Name: "Bob Example", EmailVerified: true},
		"carol":   {Subject: "sub-carol-5d04", Email: "carol@example.test", Name: "Carol Unverified", EmailVerified: false},
		"mallory": {Subject: "sub-mallory-e8b6", Email: "alice@example.test", Name: "Mallory Same Email", EmailVerified: true},
	}
}

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.offset += d
	c.mu.Unlock()
}

// harness is a small app behind webauth, signing in at the fixture issuer.
// The app records what its hooks saw, and serves /me, which needs a
// session, and /invite/{token}, which starts a sign-in with an intent.
type harness struct {
	t      *testing.T
	issuer *fixture.Issuer
	auth   *webauth.Auth
	srv    *httptest.Server
	clock  *clock

	store  *webauth.MemoryStore

	mu        sync.Mutex
	signIns   []string // "<subject> <intent> <return>"
	ended     []string // session IDs
	failures  []string
	logouts   []string // "<sub> <sid>" from back-channel logouts
	logoutErr error    // what the back-channel logout hook fails with
}

type option func(*webauth.Config)

func start(t *testing.T, opts ...option) *harness {
	t.Helper()
	h := &harness{t: t, clock: &clock{}, store: webauth.NewMemoryStore()}
	var issuerHandler http.Handler = http.NotFoundHandler()
	issuerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { issuerHandler.ServeHTTP(w, r) }))
	t.Cleanup(issuerSrv.Close)
	iss, err := fixture.New(issuerSrv.URL, fixture.Client{ID: testClientID, Secret: testSecret}, testUsers())
	if err != nil {
		t.Fatal(err)
	}
	iss.Now = h.clock.Now
	issuerHandler = iss
	h.issuer = iss

	var app http.Handler = http.NotFoundHandler()
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { app.ServeHTTP(w, r) }))
	t.Cleanup(h.srv.Close)
	iss.SetRedirectURI(h.srv.URL + webauth.CallbackPath)

	cfg := webauth.Config{
		Issuer: issuerSrv.URL, ClientID: testClientID, ClientSecret: testSecret, PublicOrigin: h.srv.URL,
		SessionTTL: time.Hour, Now: h.clock.Now, Sessions: h.store,
		Logf: func(format string, args ...any) {
			h.mu.Lock()
			h.failures = append(h.failures, fmt.Sprintf(format, args...))
			h.mu.Unlock()
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	auth, err := webauth.New(context.Background(), cfg, webauth.Hooks{
		AfterSignIn: func(s *webauth.Session, intent, returnPath string) string {
			h.mu.Lock()
			h.signIns = append(h.signIns, s.Identity.Subject+" "+intent+" "+returnPath)
			h.mu.Unlock()
			if strings.HasPrefix(intent, "invite:") {
				return "/joined/" + strings.TrimPrefix(intent, "invite:")
			}
			return returnPath
		},
		SessionEnded: func(s *webauth.Session) {
			h.mu.Lock()
			h.ended = append(h.ended, s.ID)
			h.mu.Unlock()
		},
		BackchannelLogout: func(ctx context.Context, sub, sid string) error {
			h.mu.Lock()
			h.logouts = append(h.logouts, sub+" "+sid)
			err := h.logoutErr
			h.mu.Unlock()
			if err != nil {
				return err
			}
			_, err = h.store.EndSessions(ctx, iss.URL, sub, sid)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.auth = auth
	mux := http.NewServeMux()
	auth.Routes(mux)
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		s, ok := auth.Current(r)
		if !ok {
			webauth.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "Signed_Out"})
			return
		}
		webauth.WriteJSON(w, http.StatusOK, map[string]any{"id": s.ID, "issuer": s.Identity.Issuer, "subject": s.Identity.Subject, "email": s.Identity.Email, "sid": s.Identity.SID})
	})
	mux.HandleFunc("GET /invite/{token}", func(w http.ResponseWriter, r *http.Request) {
		auth.BeginLogin(w, r, "/", "invite:"+r.PathValue("token"), true)
	})
	app = mux
	return h
}

// browser is one person's browser: its own cookies, redirects not
// followed so each step can be seen.
type browser struct {
	t      *testing.T
	h      *harness
	client *http.Client
	jar    http.CookieJar
}

func (h *harness) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: h.t, h: h, jar: jar, client: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}}
}

type response struct {
	status   int
	location string
	header   http.Header
	body     string
	fields   map[string]any
}

func (b *browser) do(method, target, origin string) response {
	b.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = b.h.srv.URL + target
	}
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := response{status: res.StatusCode, location: res.Header.Get("Location"), header: res.Header, body: string(raw)}
	json.Unmarshal(raw, &r.fields)
	return r
}

func (b *browser) get(path string) response { return b.do(http.MethodGet, path, "") }

// post sends a same-origin POST, as the app's own page does.
func (b *browser) post(path string) response { return b.do(http.MethodPost, path, b.h.srv.URL) }

// begin starts a sign-in at path and returns the issuer's authorization URL.
func (b *browser) begin(path string) string {
	b.t.Helper()
	r := b.get(path)
	if r.status != http.StatusSeeOther || !strings.HasPrefix(r.location, b.h.issuer.URL+"/oidc/authorize?") {
		b.t.Fatalf("GET %s: %d to %q, want a redirect to the issuer", path, r.status, r.location)
	}
	return r.location
}

// approve signs in at the issuer as user and returns the callback URL.
func (b *browser) approve(authorize, user string) string {
	b.t.Helper()
	r := b.get(authorize + "&login_hint=" + url.QueryEscape(user))
	if r.status != http.StatusSeeOther || !strings.HasPrefix(r.location, b.h.srv.URL+webauth.CallbackPath+"?") {
		b.t.Fatalf("the issuer answered %d to %q: %s", r.status, r.location, r.body)
	}
	return r.location
}

// signIn is the whole flow from path; it returns where the browser lands.
func (b *browser) signIn(path, user string) string {
	b.t.Helper()
	r := b.get(b.approve(b.begin(path), user))
	if r.status != http.StatusSeeOther {
		b.t.Fatalf("callback: %d", r.status)
	}
	return r.location
}

func (b *browser) session() response {
	b.t.Helper()
	r := b.get(webauth.SessionPath)
	if r.status != 200 || r.header.Get("Cache-Control") != "no-store" {
		b.t.Fatalf("session: %d, Cache-Control %q", r.status, r.header.Get("Cache-Control"))
	}
	return r
}

func (b *browser) signedIn() bool { return b.session().fields["signedIn"] == true }

func (b *browser) cookies() []*http.Cookie {
	u, _ := url.Parse(b.h.srv.URL)
	return b.jar.Cookies(u)
}

func expectStatus(t *testing.T, what string, r response, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s: %d, want %d (%s)", what, r.status, status, r.body)
	}
}

func TestSignInAndOut(t *testing.T) {
	h := start(t)
	b := h.browser()
	if b.signedIn() {
		t.Fatal("signed in before signing in")
	}
	if r := b.session(); r.fields["login"] != webauth.LoginPath || r.fields["signup"] != webauth.SignupPath {
		t.Fatalf("signed-out session: %v", r.fields)
	}
	expectStatus(t, "signed-out /me", b.get("/me"), 401)
	if got := b.signIn("/auth/login?return=/d/plans", "alice"); got != "/d/plans" {
		t.Fatalf("landed on %q", got)
	}
	r := b.session()
	user, _ := r.fields["user"].(map[string]any)
	if r.fields["signedIn"] != true || user["email"] != "alice@example.test" || user["name"] != "Alice Example" {
		t.Fatalf("session: %v", r.fields)
	}
	if _, err := time.Parse(time.RFC3339, fmt.Sprint(r.fields["expiresAt"])); err != nil {
		t.Fatalf("expiresAt: %v", r.fields["expiresAt"])
	}
	me := b.get("/me")
	expectStatus(t, "/me", me, 200)
	if me.fields["issuer"] != h.issuer.URL || me.fields["subject"] != "sub-alice-7f3a" {
		t.Fatalf("identity: %v", me.fields)
	}
	id := fmt.Sprint(me.fields["id"])
	if !h.auth.Valid(id) {
		t.Fatal("a live session is not valid")
	}
	for _, c := range b.cookies() {
		if strings.Contains(id, c.Value) || id == c.Value {
			t.Fatal("the session ID is the cookie value")
		}
	}
	h.mu.Lock()
	signIns := append([]string(nil), h.signIns...)
	h.mu.Unlock()
	if len(signIns) != 1 || signIns[0] != "sub-alice-7f3a  /d/plans" {
		t.Fatalf("AfterSignIn saw %q", signIns)
	}

	expectStatus(t, "logout", b.post(webauth.LogoutPath), 204)
	if b.signedIn() || h.auth.Valid(id) {
		t.Fatal("still signed in after logout")
	}
	h.mu.Lock()
	ended := append([]string(nil), h.ended...)
	h.mu.Unlock()
	if len(ended) != 1 || ended[0] != id {
		t.Fatalf("SessionEnded saw %q, want %q", ended, id)
	}
	expectStatus(t, "GET logout", b.get(webauth.LogoutPath), 405)
	expectStatus(t, "POST login", b.do(http.MethodPost, webauth.LoginPath, h.srv.URL), 405)
}

// Signing in again in the same browser replaces the session, and the
// app hears that the old one ended.
func TestSignInReplacesTheSession(t *testing.T) {
	h := start(t)
	b := h.browser()
	b.signIn("/auth/login", "alice")
	first := fmt.Sprint(b.get("/me").fields["id"])
	b.signIn("/auth/login", "bob")
	me := b.get("/me")
	if me.fields["subject"] != "sub-bob-2c91" || fmt.Sprint(me.fields["id"]) == first {
		t.Fatalf("after a second sign-in: %v", me.fields)
	}
	if h.auth.Valid(first) {
		t.Fatal("the replaced session is still valid")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.ended) != 1 || h.ended[0] != first {
		t.Fatalf("SessionEnded saw %q", h.ended)
	}
}

// An intent given to BeginLogin reaches AfterSignIn, kept server-side,
// and AfterSignIn chooses where the browser goes.
func TestIntentReachesAfterSignIn(t *testing.T) {
	h := start(t)
	b := h.browser()
	authorize := b.begin("/invite/tok123")
	if !strings.Contains(authorize, "screen_hint=signup") || strings.Contains(authorize, "tok123") {
		t.Fatalf("authorization URL: %s", authorize)
	}
	r := b.get(b.approve(authorize, "bob"))
	if r.location != "/joined/tok123" {
		t.Fatalf("landed on %q", r.location)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.signIns) != 1 || h.signIns[0] != "sub-bob-2c91 invite:tok123 /" {
		t.Fatalf("AfterSignIn saw %q", h.signIns)
	}
}

func TestSignupAsksForTheSignupPage(t *testing.T) {
	h := start(t)
	b := h.browser()
	if u := b.begin(webauth.SignupPath); !strings.Contains(u, "screen_hint=signup") {
		t.Fatalf("signup: %s", u)
	}
	if u := b.begin(webauth.LoginPath); strings.Contains(u, "screen_hint") {
		t.Fatalf("login: %s", u)
	}
}

func TestSessionExpires(t *testing.T) {
	h := start(t)
	b := h.browser()
	b.signIn("/auth/login", "alice")
	id := fmt.Sprint(b.get("/me").fields["id"])
	h.clock.advance(59 * time.Minute)
	if !b.signedIn() || !h.auth.Valid(id) {
		t.Fatal("signed out before the session TTL")
	}
	h.clock.advance(2 * time.Minute)
	if b.signedIn() || h.auth.Valid(id) {
		t.Fatal("still signed in after the session TTL")
	}
}

func TestLoginNegativeCases(t *testing.T) {
	h := start(t)
	failed := func(t *testing.T, b *browser, callback string) {
		t.Helper()
		r := b.get(callback)
		if r.status != 303 || r.location != webauth.FailedPath {
			t.Fatalf("callback: %d %q, want a failure", r.status, r.location)
		}
		if b.signedIn() {
			t.Fatal("a failed sign-in made a session")
		}
	}
	faults := []fixture.Fault{
		fixture.WrongCallbackIss, fixture.NoCallbackIss, fixture.ErrorCallback, fixture.WrongNonce,
		fixture.WrongAudience, fixture.WrongTokenIss, fixture.Expired, fixture.FutureIat, fixture.NoIat,
		fixture.Unverified, fixture.VerifiedAsString, fixture.NoEmail, fixture.NoSubject,
		fixture.BadSignature, fixture.UnknownKid, fixture.NoIDToken,
	}
	for _, f := range faults {
		t.Run(string(f), func(t *testing.T) {
			h.issuer.SetFault(f)
			defer h.issuer.SetFault(fixture.None)
			b := h.browser()
			failed(t, b, b.approve(b.begin("/auth/login"), "alice"))
		})
	}
	t.Run("unverified-account", func(t *testing.T) {
		b := h.browser()
		failed(t, b, b.approve(b.begin("/auth/login"), "carol"))
	})
	t.Run("state-replay", func(t *testing.T) {
		b := h.browser()
		callback := b.approve(b.begin("/auth/login"), "alice")
		if r := b.get(callback); r.location != "/" {
			t.Fatalf("first use: %q", r.location)
		}
		b.post(webauth.LogoutPath)
		failed(t, b, callback)
	})
	t.Run("other-browser", func(t *testing.T) {
		victim, attacker := h.browser(), h.browser()
		callback := attacker.approve(attacker.begin("/auth/login"), "mallory")
		victim.begin("/auth/login") // the victim has a binding cookie of their own
		failed(t, victim, callback)
	})
	t.Run("no-binding-cookie", func(t *testing.T) {
		b := h.browser()
		callback := b.approve(b.begin("/auth/login"), "alice")
		failed(t, h.browser(), callback)
	})
	t.Run("unknown-and-missing-state", func(t *testing.T) {
		b := h.browser()
		b.begin("/auth/login")
		failed(t, b, h.srv.URL+webauth.CallbackPath+"?code=x&iss="+url.QueryEscape(h.issuer.URL)+"&state=made-up")
		failed(t, b, h.srv.URL+webauth.CallbackPath+"?code=x&iss="+url.QueryEscape(h.issuer.URL))
	})
	t.Run("expired-transaction", func(t *testing.T) {
		b := h.browser()
		callback := b.approve(b.begin("/auth/login"), "alice")
		h.clock.advance(11 * time.Minute)
		failed(t, b, callback)
	})
	t.Run("code-replay", func(t *testing.T) {
		// The same code under a second transaction of the same browser:
		// the issuer spent it on the first exchange.
		b := h.browser()
		callback := b.approve(b.begin("/auth/login"), "alice")
		u, _ := url.Parse(callback)
		code := u.Query().Get("code")
		b.get(callback)
		second := b.approve(b.begin("/auth/login"), "alice")
		v, _ := url.Parse(second)
		q := v.Query()
		q.Set("code", code)
		v.RawQuery = q.Encode()
		b.post(webauth.LogoutPath)
		failed(t, b, v.String())
	})
	t.Run("open-redirect", func(t *testing.T) {
		for _, bad := range []string{"//evil.example/x", "https://evil.example", "/\\evil.example", "javascript:alert(1)", "evil"} {
			b := h.browser()
			if got := b.signIn("/auth/login?return="+url.QueryEscape(bad), "alice"); got != "/" {
				t.Fatalf("return %q led to %q", bad, got)
			}
		}
	})
	t.Run("simultaneous-tabs", func(t *testing.T) {
		b := h.browser()
		first := b.approve(b.begin("/auth/login?return=/d/first"), "alice")
		second := b.approve(b.begin("/auth/login?return=/d/second"), "alice")
		if r := b.get(second); r.location != "/d/second" {
			t.Fatalf("second tab: %q", r.location)
		}
		if r := b.get(first); r.location != "/d/first" {
			t.Fatalf("first tab: %q", r.location)
		}
		if !b.signedIn() {
			t.Fatal("not signed in")
		}
	})
	t.Run("logout-needs-same-origin", func(t *testing.T) {
		b := h.browser()
		b.signIn("/auth/login", "alice")
		expectStatus(t, "cross-site logout", b.do(http.MethodPost, webauth.LogoutPath, "https://evil.example"), 403)
		expectStatus(t, "logout without Origin", b.do(http.MethodPost, webauth.LogoutPath, ""), 403)
		if !b.signedIn() {
			t.Fatal("a cross-site logout signed the person out")
		}
	})
	t.Run("authorization-request", func(t *testing.T) {
		b := h.browser()
		u, _ := url.Parse(b.begin("/auth/login"))
		q := u.Query()
		for k, want := range map[string]string{"client_id": testClientID, "redirect_uri": h.srv.URL + webauth.CallbackPath, "response_type": "code", "code_challenge_method": "S256", "scope": "openid email profile"} {
			if q.Get(k) != want {
				t.Fatalf("%s = %q, want %q", k, q.Get(k), want)
			}
		}
		if q.Get("state") == "" || q.Get("nonce") == "" || len(q.Get("code_challenge")) != 43 || q.Has("code_verifier") {
			t.Fatalf("authorization request: %v", q)
		}
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.failures) == 0 || !strings.HasPrefix(h.failures[0], "webauth: sign-in failed: ") {
		t.Fatalf("Logf saw %q", h.failures)
	}
}

// One browser can hold only so many sign-ins in flight.
func TestPendingSignInsAreLimited(t *testing.T) {
	h := start(t)
	b := h.browser()
	for i := 0; i < 16; i++ {
		b.begin("/auth/login")
	}
	expectStatus(t, "17th sign-in", b.get("/auth/login"), 429)
	h.browser().begin("/auth/login") // another browser is not held back
}

// The cookies: host-only, HttpOnly, Lax, path /, named by the prefix.
func TestCookieAttributes(t *testing.T) {
	h := start(t)
	b := h.browser()
	r := b.get("/auth/login")
	cookies := (&http.Response{Header: r.header}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != "visi_signin" {
		t.Fatalf("sign-in cookies: %v", cookies)
	}
	b.get(b.approve(r.location, "alice"))
	names := map[string]bool{}
	for _, c := range b.cookies() {
		names[c.Name] = true
	}
	if !names["visi_session"] || !names["visi_signin"] {
		t.Fatalf("cookies after sign-in: %v", names)
	}
	for _, c := range cookies {
		if c.Domain != "" || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.Secure {
			t.Fatalf("cookie %s: %+v", c.Name, c)
		}
	}
}

func TestCookiePrefixAndFailedPath(t *testing.T) {
	h := start(t, func(c *webauth.Config) { c.CookiePrefix = "visical"; c.FailedPath = "/login?failed=1" })
	b := h.browser()
	b.signIn("/auth/login", "alice")
	names := map[string]bool{}
	for _, c := range b.cookies() {
		names[c.Name] = true
	}
	if !names["visical_session"] || !names["visical_signin"] || names["visi_session"] {
		t.Fatalf("cookies: %v", names)
	}
	if !b.signedIn() {
		t.Fatal("not signed in under a custom prefix")
	}
	h.issuer.SetFault(fixture.WrongNonce)
	other := h.browser()
	if r := other.get(other.approve(other.begin("/auth/login"), "alice")); r.location != "/login?failed=1" {
		t.Fatalf("failure went to %q", r.location)
	}
}

// Two apps on one host in development keep separate sessions when their
// prefixes differ.
func TestTwoAppsShareAHost(t *testing.T) {
	one := start(t)
	two := start(t, func(c *webauth.Config) { c.CookiePrefix = "two" })
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	b1 := &browser{t: t, h: one, jar: jar, client: client}
	b2 := &browser{t: t, h: two, jar: jar, client: client}
	b1.signIn("/auth/login", "alice")
	b2.signIn("/auth/login", "bob")
	if b1.get("/me").fields["subject"] != "sub-alice-7f3a" || b2.get("/me").fields["subject"] != "sub-bob-2c91" {
		t.Fatal("two apps on one host share a session")
	}
}

func TestConfigChecks(t *testing.T) {
	h := start(t)
	base := webauth.Config{Issuer: h.issuer.URL, ClientID: testClientID, ClientSecret: "x", PublicOrigin: "http://127.0.0.1:9"}
	bad := map[string]func(c *webauth.Config){
		"missing client id":              func(c *webauth.Config) { c.ClientID = "" },
		"origin with a path":             func(c *webauth.Config) { c.PublicOrigin = "http://127.0.0.1:9/app" },
		"non-loopback http origin":       func(c *webauth.Config) { c.PublicOrigin = "http://deck.example" },
		"production with an http issuer": func(c *webauth.Config) { c.PublicOrigin = "https://deck.example"; c.Production = true },
		"production with an http origin": func(c *webauth.Config) { c.Production = true },
		"cookie prefix with a space":     func(c *webauth.Config) { c.CookiePrefix = "my app" },
		"cookie prefix with a semicolon": func(c *webauth.Config) { c.CookiePrefix = "a;b" },
		"absolute failed path":           func(c *webauth.Config) { c.FailedPath = "https://evil.example/" },
		"protocol-relative failed path":  func(c *webauth.Config) { c.FailedPath = "//evil.example/" },
	}
	for name, change := range bad {
		cfg := base
		change(&cfg)
		if _, err := webauth.New(context.Background(), cfg, webauth.Hooks{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := webauth.New(context.Background(), base, webauth.Hooks{}); err != nil {
		t.Fatalf("a loopback development config was refused: %v", err)
	}
	cfg := base
	cfg.Issuer = h.issuer.URL + "/other"
	if _, err := webauth.New(context.Background(), cfg, webauth.Hooks{}); err == nil {
		t.Error("an issuer whose discovery names another issuer was accepted")
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "/",
		"/":                             "/",
		"/d/abc?x=1#top":                "/d/abc?x=1#top",
		"d/abc":                         "/",
		"//evil.example":                "/",
		"/\\evil.example":               "/",
		"/a\\b":                         "/",
		"https://evil.example":          "/",
		"javascript:alert(1)":           "/",
		"/a\nb":                         "/",
		"/" + strings.Repeat("a", 1024): "/",
	} {
		if got := webauth.SafeReturn(in); got != want {
			t.Errorf("SafeReturn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	h := start(t)
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	if h.auth.SameOrigin(r) {
		t.Fatal("no Origin was accepted")
	}
	r.Header.Set("Origin", h.srv.URL)
	if !h.auth.SameOrigin(r) {
		t.Fatal("the app's own origin was refused")
	}
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if h.auth.SameOrigin(r) {
		t.Fatal("a cross-site fetch was accepted")
	}
	if h.auth.Callback() != h.srv.URL+webauth.CallbackPath {
		t.Fatalf("Callback() = %q", h.auth.Callback())
	}
}
