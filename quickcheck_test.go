package webauth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
)

// startQuickCheck starts a redirect-mode app with a signed-out page at /d/{id}
// that calls auth.QuickCheck before rendering a sign-in prompt.
func startQuickCheck(t *testing.T, opts ...option) *harness {
	t.Helper()
	h := &harness{t: t, clock: &clock{}}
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
		SessionTTL: time.Hour, Now: h.clock.Now, QuickCheck: true,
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
			return returnPath
		},
		SessionEnded: func(s *webauth.Session) {
			h.mu.Lock()
			h.ended = append(h.ended, s.ID)
			h.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(auth.Close)
	h.auth = auth

	mux := http.NewServeMux()
	auth.Routes(mux)
	mux.HandleFunc("GET /signup-handler", auth.HandleSignup)
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		s, ok := auth.Current(r)
		if !ok {
			webauth.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "Signed_Out"})
			return
		}
		webauth.WriteJSON(w, http.StatusOK, map[string]any{"id": s.ID, "issuer": s.Identity.Issuer, "subject": s.Identity.Subject, "email": s.Identity.Email})
	})
	mux.HandleFunc("/d/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, ok := auth.Current(r)
		if !ok {
			if auth.QuickCheck(w, r, r.URL.RequestURI()) {
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "prompt:%s", r.URL.RequestURI())
			return
		}
		fmt.Fprintf(w, "doc:%s:%s", r.PathValue("id"), s.Identity.Subject)
	})
	mux.HandleFunc("GET /unsafe-check", func(w http.ResponseWriter, r *http.Request) {
		if auth.QuickCheck(w, r, r.URL.Query().Get("target")) {
			return
		}
		fmt.Fprint(w, "prompt")
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "root:%s", r.URL.RawQuery)
	})
	app = mux
	return h
}

func (b *browser) setIssuerCookie(name, value string) {
	u, _ := url.Parse(b.h.issuer.URL)
	b.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

func (b *browser) follow(start string) (response, []string) {
	b.t.Helper()
	next := start
	var seen []string
	for hop := 0; hop < 12; hop++ {
		if strings.HasPrefix(next, "/") {
			next = b.h.srv.URL + next
		}
		seen = append(seen, next)
		r := b.get(next)
		if r.status != http.StatusSeeOther && r.status != http.StatusFound {
			return r, seen
		}
		loc, err := url.Parse(r.location)
		if err != nil {
			b.t.Fatalf("bad Location %q: %v", r.location, err)
		}
		if !loc.IsAbs() {
			base, _ := url.Parse(next)
			loc = base.ResolveReference(loc)
		}
		next = loc.String()
	}
	b.t.Fatalf("too many redirects: %v", seen)
	return response{}, nil
}

func cookieByName(header http.Header, name string) *http.Cookie {
	for _, c := range (&http.Response{Header: header}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Signed in on the issuer: one quick check signs the browser into the app and
// lands on the original page with no click.
func TestRedirectQuickCheckSignedIn(t *testing.T) {
	h := startQuickCheck(t)
	b := h.browser()
	b.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))

	first := b.get("/d/plans?v=2")
	if first.status != http.StatusSeeOther {
		t.Fatalf("first GET: %d %q", first.status, first.body)
	}
	authURL, err := url.Parse(first.location)
	if err != nil || authURL.Path != "/oidc/authorize" || authURL.Query().Get("prompt") != "none" {
		t.Fatalf("authorize redirect: %q", first.location)
	}
	checked := cookieByName(first.header, "visi_checked")
	if checked == nil || checked.MaxAge != 600 || !checked.HttpOnly || checked.Path != "/" || checked.SameSite != http.SameSiteLaxMode {
		t.Fatalf("checked cookie: %+v", checked)
	}

	last, seen := b.follow(first.location)
	if last.status != http.StatusOK || last.body != "doc:plans:sub-alice-7f3a" {
		t.Fatalf("landed %d %q via %v", last.status, last.body, seen)
	}
	if !strings.HasSuffix(seen[len(seen)-1], "/d/plans?v=2") {
		t.Fatalf("final URL = %q, want /d/plans?v=2", seen[len(seen)-1])
	}
	if h.issuer.Exchanges() != 1 {
		t.Fatalf("exchanges = %d, want 1", h.issuer.Exchanges())
	}
	if !b.signedIn() {
		t.Fatal("expected signed-in session after quick check")
	}
}

// Signed out at the issuer: login_required returns to the original page signed
// out, with no error page, nothing logged, and no second check within 600 s.
func TestRedirectQuickCheckLoginRequiredAndCheckedCookie(t *testing.T) {
	h := startQuickCheck(t)
	b := h.browser()

	first := b.get("/d/plans?v=2")
	if first.status != http.StatusSeeOther {
		t.Fatalf("first GET: %d %q", first.status, first.body)
	}
	checked := cookieByName(first.header, "visi_checked")
	if checked == nil || checked.MaxAge != 600 {
		t.Fatalf("checked cookie: %+v", checked)
	}
	last, seen := b.follow(first.location)
	if last.status != http.StatusUnauthorized || last.body != "prompt:/d/plans?v=2" {
		t.Fatalf("after login_required: %d %q via %v", last.status, last.body, seen)
	}
	if !strings.HasSuffix(seen[len(seen)-1], "/d/plans?v=2") {
		t.Fatalf("final URL = %q", seen[len(seen)-1])
	}
	if b.signedIn() {
		t.Fatal("signed in after login_required")
	}
	h.mu.Lock()
	logs := append([]string(nil), h.failures...)
	h.mu.Unlock()
	if len(logs) != 0 {
		t.Fatalf("login_required should not be logged, got %q", logs)
	}

	// Reload within 600 s: _checked stops a second check, even if the browser
	// now has a suite session.
	b.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))
	reload := b.get("/d/plans?v=2")
	if reload.status != http.StatusUnauthorized || reload.body != "prompt:/d/plans?v=2" {
		t.Fatalf("reload within window: %d %q %q", reload.status, reload.location, reload.body)
	}
	if h.issuer.Exchanges() != 0 {
		t.Fatalf("unexpected token exchange while _checked is set: %d", h.issuer.Exchanges())
	}
}

// Any other failure on a quick check also returns to the original page signed
// out, with no error page, and logs the failure.
func TestRedirectQuickCheckOtherFailuresReturnToPage(t *testing.T) {
	for _, f := range []fixture.Fault{fixture.ErrorCallback, fixture.WrongCallbackIss, fixture.Expired, fixture.Unverified} {
		t.Run(string(f), func(t *testing.T) {
			h := startQuickCheck(t)
			h.issuer.SetFault(f)
			b := h.browser()
			b.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))

			last, seen := b.follow("/d/plans?tab=1")
			if last.status != http.StatusUnauthorized || last.body != "prompt:/d/plans?tab=1" {
				t.Fatalf("fault %s: %d %q via %v", f, last.status, last.body, seen)
			}
			if b.signedIn() {
				t.Fatalf("fault %s: signed in", f)
			}
			h.mu.Lock()
			logs := append([]string(nil), h.failures...)
			h.mu.Unlock()
			if len(logs) == 0 || !strings.HasPrefix(logs[0], "webauth: quick check failed: ") {
				t.Fatalf("fault %s: expected quick check failure log, got %q", f, logs)
			}
		})
	}
}

// Logout sets the _checked cookie so reloading a page does not immediately
// sign the browser back in via the suite session.
func TestRedirectQuickCheckLogoutPreventsImmediateReSignIn(t *testing.T) {
	h := startQuickCheck(t)
	b := h.browser()
	b.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))

	last, _ := b.follow("/d/plans")
	if last.status != http.StatusOK || !b.signedIn() {
		t.Fatalf("initial sign-in: %d %q", last.status, last.body)
	}
	// Clear _checked from the initial check to verify logout itself sets it.
	appURL, _ := url.Parse(h.srv.URL)
	b.jar.SetCookies(appURL, []*http.Cookie{{Name: "visi_checked", Value: "", Path: "/", MaxAge: -1}})

	out := b.post(webauth.LogoutPath)
	if out.status != http.StatusNoContent {
		t.Fatalf("logout: %d %q", out.status, out.body)
	}
	checked := cookieByName(out.header, "visi_checked")
	if checked == nil || checked.MaxAge != 600 || !checked.HttpOnly || checked.Path != "/" {
		t.Fatalf("logout checked cookie: %+v", checked)
	}
	if b.signedIn() {
		t.Fatal("still signed in after logout")
	}

	// Reloading /d/plans shows the signed-out prompt without hitting the issuer.
	reload := b.get("/d/plans")
	if reload.status != http.StatusUnauthorized || reload.body != "prompt:/d/plans" {
		t.Fatalf("reload after logout: %d %q %q", reload.status, reload.location, reload.body)
	}
}

// With QuickCheck off (the default), QuickCheck is a no-op and logout does not
// set _checked; redirect mode behaves identically to v0.3.0.
func TestRedirectQuickCheckOff(t *testing.T) {
	h := startQuickCheck(t, func(c *webauth.Config) { c.QuickCheck = false })
	b := h.browser()
	b.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))

	r := b.get("/d/plans")
	if r.status != http.StatusUnauthorized || r.body != "prompt:/d/plans" {
		t.Fatalf("GET /d/plans with QuickCheck off: %d %q %q", r.status, r.location, r.body)
	}
	if cookieByName(r.header, "visi_checked") != nil {
		t.Fatal("QuickCheck off set _checked cookie")
	}

	// Ordinary sign-in still works as before.
	if got := b.signIn("/auth/login?return=/d/plans", "alice"); got != "/d/plans" {
		t.Fatalf("ordinary sign-in landed on %q", got)
	}
	out := b.post(webauth.LogoutPath)
	if out.status != http.StatusNoContent {
		t.Fatalf("logout: %d", out.status)
	}
	if cookieByName(out.header, "visi_checked") != nil {
		t.Fatal("logout set _checked cookie when QuickCheck is off")
	}
}

// Callbacks with an unknown state, wrong iss, or from another browser are
// refused even when QuickCheck is enabled.
func TestRedirectQuickCheckCallbackRefusals(t *testing.T) {
	h := startQuickCheck(t)

	// 1. State it didn't start.
	b := h.browser()
	r := b.get(webauth.CallbackPath + "?state=never-started&code=x&iss=" + url.QueryEscape(h.issuer.URL))
	if r.status != http.StatusSeeOther || r.location != webauth.FailedPath || b.signedIn() {
		t.Fatalf("unknown state: %d %q signedIn=%v", r.status, r.location, b.signedIn())
	}

	// 2. Wrong iss on ordinary sign-in.
	h.issuer.SetFault(fixture.WrongCallbackIss)
	b = h.browser()
	cb := b.approve(b.begin("/auth/login?return=/d/secret"), "alice")
	r = b.get(cb)
	if r.status != http.StatusSeeOther || r.location != webauth.FailedPath || b.signedIn() {
		t.Fatalf("wrong iss: %d %q signedIn=%v", r.status, r.location, b.signedIn())
	}
	h.issuer.SetFault(fixture.None)

	// 3. Callback from another browser (both missing and mismatched binding
	// cookie) is refused and does not consume or leak the rightful browser's
	// quick check.
	owner := h.browser()
	owner.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))
	start := owner.get("/d/private")
	if start.status != http.StatusSeeOther {
		t.Fatalf("start quick check: %d", start.status)
	}
	// Simulate the issuer answering for owner.
	issResp := owner.get(start.location)
	if issResp.status != http.StatusSeeOther || !strings.HasPrefix(issResp.location, h.srv.URL+webauth.CallbackPath+"?") {
		t.Fatalf("issuer response: %d %q", issResp.status, issResp.location)
	}
	// Another browser with no cookie.
	stranger := h.browser()
	if res := stranger.get(issResp.location); res.status != http.StatusSeeOther || res.location != webauth.FailedPath || stranger.signedIn() {
		t.Fatalf("stranger without cookie: %d %q signedIn=%v", res.status, res.location, stranger.signedIn())
	}
	// Another browser with its own binding cookie.
	other := h.browser()
	other.begin("/auth/login")
	if res := other.get(issResp.location); res.status != http.StatusSeeOther || res.location != webauth.FailedPath || other.signedIn() {
		t.Fatalf("other browser: %d %q signedIn=%v", res.status, res.location, other.signedIn())
	}
	// The rightful browser can still finish, once.
	if res := owner.get(issResp.location); res.status != http.StatusSeeOther || res.location != "/d/private" || !owner.signedIn() {
		t.Fatalf("owner finish: %d %q signedIn=%v", res.status, res.location, owner.signedIn())
	}
	// Replay by the owner is refused.
	owner.post(webauth.LogoutPath)
	if res := owner.get(issResp.location); res.status != http.StatusSeeOther || res.location != webauth.FailedPath || owner.signedIn() {
		t.Fatalf("replay: %d %q signedIn=%v", res.status, res.location, owner.signedIn())
	}
}

// Redirect mode honors both return and return_to (keeping them same-origin),
// supports screen_hint=signup via /auth/signup and HandleSignup, and guards
// QuickCheck against non-GET requests and unsafe return paths.
func TestRedirectReturnToSignupAndGuards(t *testing.T) {
	h := startQuickCheck(t)

	// return_to on /auth/login
	b := h.browser()
	if got := b.signIn("/auth/login?return_to=%2Fd%2Fdoc1%3Fa%3D1", "alice"); got != "/d/doc1?a=1" {
		t.Fatalf("login return_to landed on %q", got)
	}

	// return_to + screen_hint=signup on /auth/signup and HandleSignup
	for _, path := range []string{webauth.SignupPath, "/signup-handler"} {
		b := h.browser()
		authURL := b.begin(path + "?return_to=%2Fd%2Fdoc2")
		u, _ := url.Parse(authURL)
		if u.Query().Get("screen_hint") != "signup" {
			t.Fatalf("%s missing screen_hint=signup: %s", path, authURL)
		}
		if r := b.get(b.approve(authURL, "bob")); r.location != "/d/doc2" {
			t.Fatalf("%s landed on %q", path, r.location)
		}
	}

	// Unsafe return_to on /auth/login and /auth/signup stays same-origin.
	for _, bad := range []string{"//evil.example/x", "https://evil.example/x", "/\\evil.example", "javascript:alert(1)"} {
		b := h.browser()
		if got := b.signIn("/auth/login?return_to="+url.QueryEscape(bad), "alice"); got != "/" {
			t.Fatalf("unsafe login return_to %q -> %q", bad, got)
		}
		b2 := h.browser()
		if got := b2.signIn("/auth/signup?return_to="+url.QueryEscape(bad), "alice"); got != "/" {
			t.Fatalf("unsafe signup return_to %q -> %q", bad, got)
		}
		// Unsafe return path on QuickCheck also falls back to "/".
		b3 := h.browser()
		last, seen := b3.follow("/unsafe-check?target=" + url.QueryEscape(bad))
		if last.status != http.StatusOK || seen[len(seen)-1] != h.srv.URL+"/" {
			t.Fatalf("unsafe quick check %q -> %d %v", bad, last.status, seen)
		}
	}

	// Non-GET request never triggers QuickCheck.
	bPost := h.browser()
	bPost.setIssuerCookie(fixture.SuiteCookie, h.issuer.SignInSuite("alice"))
	r := bPost.post("/d/plans")
	if r.status != http.StatusUnauthorized || r.body != "prompt:/d/plans" {
		t.Fatalf("POST /d/plans: %d %q", r.status, r.body)
	}

	// When a browser hits maxPendingPerBrowser, QuickCheck returns false
	// cleanly without writing 429 so the page renders its signed-out prompt.
	bCap := h.browser()
	for i := 0; i < 16; i++ {
		bCap.begin("/auth/login")
	}
	res := bCap.get("/d/plans")
	if res.status != http.StatusUnauthorized || res.body != "prompt:/d/plans" {
		t.Fatalf("QuickCheck at capacity: %d %q", res.status, res.body)
	}
	if cookieByName(res.header, "visi_checked") != nil {
		t.Fatal("QuickCheck at capacity should not write headers or cookies")
	}
}
