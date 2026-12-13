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

type headlessHarness struct {
	t         *testing.T
	issuer    *fixture.Issuer
	issuerSrv *httptest.Server
	auth      *webauth.Auth
	srv       *httptest.Server
	clock     *clock

	mu      sync.Mutex
	signIns []string
	ended   []string
	logs    []string
}

func startHeadless(t *testing.T, cfgOpt func(*webauth.Config), hOpt func(*webauth.HeadlessConfig)) *headlessHarness {
	t.Helper()
	hh := &headlessHarness{t: t, clock: &clock{}}

	var issuerHandler http.Handler = http.NotFoundHandler()
	hh.issuerSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(hh.issuerSrv.Close)

	iss, err := fixture.New(hh.issuerSrv.URL, fixture.Client{ID: testClientID, Secret: testSecret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	iss.Now = hh.clock.Now
	issuerHandler = iss
	hh.issuer = iss

	var appHandler http.Handler = http.NotFoundHandler()
	hh.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(hh.srv.Close)

	cfg := webauth.Config{
		Issuer:       hh.issuerSrv.URL,
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: hh.srv.URL,
		SessionTTL:   time.Hour,
		Now:          hh.clock.Now,
		Logf: func(format string, args ...any) {
			hh.mu.Lock()
			hh.logs = append(hh.logs, fmt.Sprintf(format, args...))
			hh.mu.Unlock()
		},
	}
	if cfgOpt != nil {
		cfgOpt(&cfg)
	}
	hcfg := webauth.HeadlessConfig{
		Product:       "VisiWrite",
		SignupMessage: "One account works across the suite.",
	}
	if hOpt != nil {
		hOpt(&hcfg)
	}

	auth, err := webauth.NewHeadless(context.Background(), cfg, hcfg, webauth.Hooks{
		AfterSignIn: func(s *webauth.Session, intent, returnPath string) string {
			hh.mu.Lock()
			hh.signIns = append(hh.signIns, s.Identity.Subject+" "+intent+" "+returnPath)
			hh.mu.Unlock()
			if returnPath == "/hook-override" {
				return "/landed-from-hook"
			}
			return returnPath
		},
		SessionEnded: func(s *webauth.Session) {
			hh.mu.Lock()
			hh.ended = append(hh.ended, s.ID)
			hh.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(auth.Close)
	hh.auth = auth

	mux := http.NewServeMux()
	auth.Routes(mux)
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		s, ok := auth.Current(r)
		if !ok {
			webauth.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "Signed_Out"})
			return
		}
		webauth.WriteJSON(w, http.StatusOK, map[string]any{
			"id":      s.ID,
			"issuer":  s.Identity.Issuer,
			"subject": s.Identity.Subject,
			"email":   s.Identity.Email,
			"name":    s.Identity.Name,
		})
	})
	appHandler = mux
	return hh
}

func (hh *headlessHarness) recordedLogs() []string {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	out := make([]string, len(hh.logs))
	copy(out, hh.logs)
	return out
}

type headlessBrowser struct {
	t      *testing.T
	hh     *headlessHarness
	client *http.Client
	jar    http.CookieJar
}

func (hh *headlessHarness) browser() *headlessBrowser {
	jar, _ := cookiejar.New(nil)
	return &headlessBrowser{
		t:   hh.t,
		hh:  hh,
		jar: jar,
		client: &http.Client{
			Jar:           jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Timeout:       10 * time.Second,
		},
	}
}

func (b *headlessBrowser) doForm(method, path string, form url.Values, headers map[string]string) response {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, b.hh.srv.URL+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := response{status: res.StatusCode, location: res.Header.Get("Location"), header: res.Header, body: string(raw)}
	_ = json.Unmarshal(raw, &r.fields)
	return r
}

func (b *headlessBrowser) get(path string) response {
	return b.doForm(http.MethodGet, path, nil, nil)
}

func (b *headlessBrowser) postForm(path string, form url.Values) response {
	return b.doForm(http.MethodPost, path, form, map[string]string{"Origin": b.hh.srv.URL})
}

func (b *headlessBrowser) cookies() []*http.Cookie {
	u, _ := url.Parse(b.hh.srv.URL)
	return b.jar.Cookies(u)
}

func findResponseCookie(r response, name string) *http.Cookie {
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertHeadlessPage(t *testing.T, r response, wantStatus int, wants ...string) {
	t.Helper()
	if r.status != wantStatus {
		t.Fatalf("status = %d, want %d\n%s", r.status, wantStatus, r.body)
	}
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if rp := r.header.Get("Referrer-Policy"); rp != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", rp)
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") ||
		!strings.Contains(csp, "object-src 'none'") ||
		!strings.Contains(csp, "base-uri 'none'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("incomplete CSP: %q", csp)
	}
	stripped := strings.ReplaceAll(r.body, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`, "")
	if strings.Contains(stripped, "<script") || strings.Contains(r.body, "<style") || strings.Contains(r.body, "style=") {
		t.Fatalf("unexpected script or inline style in page:\n%s", r.body)
	}
	for _, want := range wants {
		if !strings.Contains(r.body, want) {
			t.Fatalf("page missing %q:\n%s", want, r.body)
		}
	}
}

// Spec test item 5: Headless sign-in, safe return from return & return_to,
// unsafe paths fall back to "/", AfterSignIn decides destination.
func TestHeadlessSignInAndReturnPaths(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	// GET /auth/login accepts return and return_to.
	g1 := b.get("/auth/login?return=%2Fd%2Fplans%3Fv%3D2")
	assertHeadlessPage(t, g1, http.StatusOK,
		`<title>Sign in · VisiWrite</title>`,
		`name="return" value="/d/plans?v=2"`,
		`autocomplete="username"`,
		`autocomplete="current-password"`,
	)
	g2 := b.get("/auth/login?return_to=%2Fd%2Flegacy")
	assertHeadlessPage(t, g2, http.StatusOK, `name="return" value="/d/legacy"`)

	// POST /auth/login with "return" sets session cookie and redirects.
	r1 := b.postForm(webauth.LoginPath, url.Values{
		"email":    {"alice@example.test"},
		"password": {"alice-password"},
		"return":   {"/d/plans?v=2"},
	})
	if r1.status != http.StatusSeeOther || r1.location != "/d/plans?v=2" {
		t.Fatalf("login with return = %d %q, want 303 /d/plans?v=2", r1.status, r1.location)
	}
	sc := findResponseCookie(r1, "visi_session")
	if sc == nil || sc.Value == "" || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" || sc.MaxAge != 3600 {
		t.Fatalf("unexpected session cookie: %+v", sc)
	}
	me1 := b.get("/me")
	expectStatus(t, "/me", me1, 200)
	firstID := fmt.Sprint(me1.fields["id"])
	if me1.fields["subject"] != "sub-alice-7f3a" || me1.fields["email"] != "alice@example.test" {
		t.Fatalf("/me = %v", me1.fields)
	}

	// POST /auth/login with "return_to" also works and replaces old session (SessionEnded fires).
	r2 := b.postForm(webauth.LoginPath, url.Values{
		"email":     {"bob@example.test"},
		"password":  {"bob-password"},
		"return_to": {"/d/from-return-to"},
	})
	if r2.status != http.StatusSeeOther || r2.location != "/d/from-return-to" {
		t.Fatalf("login with return_to = %d %q, want 303 /d/from-return-to", r2.status, r2.location)
	}
	if hh.auth.Valid(firstID) {
		t.Fatal("replaced session is still valid")
	}
	hh.mu.Lock()
	ended := append([]string(nil), hh.ended...)
	hh.mu.Unlock()
	if len(ended) != 1 || ended[0] != firstID {
		t.Fatalf("SessionEnded = %v, want [%s]", ended, firstID)
	}

	// Unsafe return paths fall back to "/".
	for _, fieldName := range []string{"return", "return_to"} {
		for _, unsafe := range []string{"//evil", "https://evil", `/\evil`} {
			ru := hh.browser().postForm(webauth.LoginPath, url.Values{
				"email":    {"alice@example.test"},
				"password": {"alice-password"},
				fieldName:  {unsafe},
			})
			if ru.status != http.StatusSeeOther || ru.location != "/" {
				t.Fatalf("%s=%q -> %d %q, want 303 /", fieldName, unsafe, ru.status, ru.location)
			}
		}
	}

	// AfterSignIn decides the destination.
	rh := hh.browser().postForm(webauth.LoginPath, url.Values{
		"email":    {"alice@example.test"},
		"password": {"alice-password"},
		"return":   {"/hook-override"},
	})
	if rh.status != http.StatusSeeOther || rh.location != "/landed-from-hook" {
		t.Fatalf("AfterSignIn destination = %d %q, want 303 /landed-from-hook", rh.status, rh.location)
	}

	// GET /auth/callback redirects to /auth/login; GET /auth/account.css serves cacheable CSS.
	cb := b.get(webauth.CallbackPath)
	if cb.status != http.StatusSeeOther || cb.location != webauth.LoginPath {
		t.Fatalf("GET /auth/callback = %d %q", cb.status, cb.location)
	}
	css := b.get(webauth.StylesheetPath)
	if css.status != http.StatusOK || !strings.Contains(css.header.Get("Content-Type"), "text/css") ||
		!strings.Contains(css.header.Get("Cache-Control"), "max-age=") || len(css.body) == 0 {
		t.Fatalf("GET /auth/account.css = %d ct=%q cc=%q len=%d", css.status, css.header.Get("Content-Type"), css.header.Get("Cache-Control"), len(css.body))
	}

	// /api/auth/session and /api/auth/logout keep exact v0.1.0 JSON and behaviour.
	sess := b.get(webauth.SessionPath)
	if sess.status != 200 || sess.fields["signedIn"] != true {
		t.Fatalf("session = %d %v", sess.status, sess.fields)
	}
	logout := b.postForm(webauth.LogoutPath, nil)
	expectStatus(t, "logout", logout, 204)
	sessOut := b.get(webauth.SessionPath)
	if sessOut.fields["signedIn"] != false || sessOut.fields["login"] != webauth.LoginPath || sessOut.fields["signup"] != webauth.SignupPath {
		t.Fatalf("signed-out session = %v", sessOut.fields)
	}
}

// Spec test item 6: Wrong password, captcha refusal, 429, 5xx, network failure.
func TestHeadlessLoginFailures(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	post := func(pw string) response {
		return b.postForm(webauth.LoginPath, url.Values{
			"email":    {"alice@example.test"},
			"password": {pw},
			"return":   {"/d/doc1"},
		})
	}

	// Wrong password.
	w := post("wrong-password")
	assertHeadlessPage(t, w, http.StatusOK, `role="alert"`, "That email and password don&#39;t match.", `value="alice@example.test"`, `name="return" value="/d/doc1"`)
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("wrong password set session cookie")
	}

	// Captcha refusal (422).
	hh.issuer.SetFault(fixture.CaptchaRequired)
	w = post("alice-password")
	assertHeadlessPage(t, w, http.StatusOK, `role="alert"`, "Complete the check below, then try again.")
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("captcha refusal set session cookie")
	}

	// Rate limit (429).
	hh.issuer.SetFault(fixture.RateLimited)
	w = post("alice-password")
	assertHeadlessPage(t, w, http.StatusOK, `role="alert"`, "Too many attempts. Try again in 15 minutes.")
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("429 set session cookie")
	}

	// Grid 5xx.
	hh.issuer.SetFault(fixture.ServerError)
	w = post("alice-password")
	assertHeadlessPage(t, w, http.StatusOK, `role="alert"`, "VisiWrite couldn&#39;t reach the sign-in service. Try again in a minute.")
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("5xx set session cookie")
	}

	// Network failure.
	hh.issuer.SetFault(fixture.None)
	hh.issuerSrv.Close()
	w = post("alice-password")
	assertHeadlessPage(t, w, http.StatusOK, `role="alert"`, "VisiWrite couldn&#39;t reach the sign-in service. Try again in a minute.")
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("network failure set session cookie")
	}

	// Body > 16 KiB -> 413.
	big := strings.Repeat("x", (16<<10)+100)
	over := b.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {big}})
	if over.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST status = %d, want 413", over.status)
	}
}

// Spec test item 7: Two-step MFA challenge cookie, bad code, missing cookie, good code clears cookie.
func TestHeadlessTwoStepMFA(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	// GET /auth/mfa redirects to /auth/login preserving return path.
	gm := b.get("/auth/mfa?return=%2Fd%2Fdoc7")
	if gm.status != http.StatusSeeOther || gm.location != "/auth/login?return=%2Fd%2Fdoc7" {
		t.Fatalf("GET /auth/mfa = %d %q", gm.status, gm.location)
	}

	// Step 1: login returns 202 -> MFA form + challenge cookie.
	step1 := b.postForm(webauth.LoginPath, url.Values{
		"email":    {"mfa@example.test"},
		"password": {"mfa-password"},
		"return":   {"/d/doc7"},
	})
	assertHeadlessPage(t, step1, http.StatusOK, "Two-step sign-in", `action="/auth/mfa"`, `autocomplete="one-time-code"`, `inputmode="numeric"`, `name="return" value="/d/doc7"`)
	if findResponseCookie(step1, "visi_session") != nil {
		t.Fatal("MFA step 1 must not set session cookie")
	}
	mfaCookie := findResponseCookie(step1, "visi_mfa")
	if mfaCookie == nil || mfaCookie.Value == "" || !mfaCookie.HttpOnly || mfaCookie.MaxAge != 300 || mfaCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected MFA cookie: %+v", mfaCookie)
	}
	if strings.Contains(step1.body, mfaCookie.Value) {
		t.Fatal("challenge id leaked into HTML")
	}

	// Bad code shows the MFA form again with error.
	bad := b.postForm(webauth.MFAPath, url.Values{"code": {"000000"}, "return": {"/d/doc7"}})
	assertHeadlessPage(t, bad, http.StatusOK, `role="alert"`, "That code didn&#39;t work. Check it and try again.", `action="/auth/mfa"`)
	if findResponseCookie(bad, "visi_session") != nil {
		t.Fatal("bad MFA code set session cookie")
	}

	// Missing cookie goes back to sign-in without calling Grid.
	hh.issuer.ResetAppCalls()
	missing := hh.browser().postForm(webauth.MFAPath, url.Values{"code": {"123456"}, "return": {"/d/doc7"}})
	assertHeadlessPage(t, missing, http.StatusOK, `role="alert"`, "That took too long. Sign in again.", `action="/auth/login"`, `name="return" value="/d/doc7"`)
	if calls := hh.issuer.AppCalls(); len(calls) != 0 {
		t.Fatalf("missing MFA cookie must not call Grid, got %+v", calls)
	}

	// Good code signs in, redirects, and clears MFA cookie.
	step2 := b.postForm(webauth.MFAPath, url.Values{"code": {"123456"}, "return": {"/d/doc7"}})
	if step2.status != http.StatusSeeOther || step2.location != "/d/doc7" {
		t.Fatalf("MFA success = %d %q, want 303 /d/doc7", step2.status, step2.location)
	}
	if findResponseCookie(step2, "visi_session") == nil {
		t.Fatal("MFA success did not set session cookie")
	}
	cleared := findResponseCookie(step2, "visi_mfa")
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("MFA cookie not cleared on success: %+v", cleared)
	}
	me := b.get("/me")
	if me.status != 200 || me.fields["subject"] != "sub-mfa-9a4e" {
		t.Fatalf("MFA /me = %d %v", me.status, me.fields)
	}
}

// Spec test item 8: Unverified email and resend.
func TestHeadlessUnverifiedAndResend(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	// Unverified login shows confirm page with resend form, no session.
	w := b.postForm(webauth.LoginPath, url.Values{
		"email":    {"carol@example.test"},
		"password": {"carol-password"},
		"return":   {"/d/doc2"},
	})
	assertHeadlessPage(t, w, http.StatusOK,
		"Confirm your email",
		"carol@example.test",
		`action="/auth/resend"`,
		`name="email" value="carol@example.test"`,
		`name="return" value="/d/doc2"`,
	)
	if findResponseCookie(w, "visi_session") != nil {
		t.Fatal("unverified email set session cookie")
	}

	// POST /auth/resend confirms a new link is on its way.
	rw := b.postForm(webauth.ResendPath, url.Values{"email": {"carol@example.test"}, "return": {"/d/doc2"}})
	assertHeadlessPage(t, rw, http.StatusOK, "Check your email", "a new link is on its way", `action="/auth/resend"`)

	// GET /auth/resend redirects to /auth/login.
	gw := b.get(webauth.ResendPath)
	if gw.status != http.StatusSeeOther || gw.location != webauth.LoginPath {
		t.Fatalf("GET /auth/resend = %d %q", gw.status, gw.location)
	}
}

// Spec test item 9: Signup: short password refused locally, 400 field errors, 200, 404.
func TestHeadlessSignup(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	gw := b.get("/auth/signup?return=%2Fd%2Fdoc3")
	assertHeadlessPage(t, gw, http.StatusOK,
		"Create your account",
		"One account works across the suite.",
		`action="/auth/signup"`,
		`autocomplete="name"`,
		`autocomplete="email"`,
		`autocomplete="new-password"`,
		`name="return" value="/d/doc3"`,
	)

	// Short password refused locally before calling Grid.
	hh.issuer.ResetAppCalls()
	short := b.postForm(webauth.SignupPath, url.Values{
		"name":     {"Ada Lovelace"},
		"email":    {"ada@example.test"},
		"password": {"1234567"},
	})
	assertHeadlessPage(t, short, http.StatusOK, `role="alert"`, "Use a password of 8 characters or more.", `value="Ada Lovelace"`, `value="ada@example.test"`)
	if calls := hh.issuer.AppCalls(); len(calls) != 0 {
		t.Fatalf("short password called Grid: %+v", calls)
	}

	// 400 field errors: short name and invalid email.
	badName := b.postForm(webauth.SignupPath, url.Values{
		"name":     {"A"},
		"email":    {"ada@example.test"},
		"password": {"long enough password"},
	})
	assertHeadlessPage(t, badName, http.StatusOK, `role="alert"`, "Enter your name (at least 2 characters).")

	badEmail := b.postForm(webauth.SignupPath, url.Values{
		"name":     {"Ada Lovelace"},
		"email":    {"not-an-email"},
		"password": {"long enough password"},
	})
	assertHeadlessPage(t, badEmail, http.StatusOK, `role="alert"`, "Enter a valid email address.")

	// 200 success -> check your email with resend form.
	ok := b.postForm(webauth.SignupPath, url.Values{
		"name":     {"Ada Lovelace"},
		"email":    {"ada@example.test"},
		"password": {"long enough password"},
		"return":   {"/d/doc3"},
	})
	assertHeadlessPage(t, ok, http.StatusOK, "Check your email", "ada@example.test", `action="/auth/resend"`, `name="return" value="/d/doc3"`)

	// 404 from Grid register (signups closed).
	hh.issuer.SetFault(fixture.SignupsClosed)
	closed := b.postForm(webauth.SignupPath, url.Values{
		"name":     {"Ada Lovelace"},
		"email":    {"ada@example.test"},
		"password": {"long enough password"},
	})
	assertHeadlessPage(t, closed, http.StatusOK, `role="alert"`, "New accounts aren&#39;t open yet.", `action="/auth/signup"`)
}

// Spec test item 10: Forgot, reset (bad token refused locally, short password,
// expired, success), verify (success, bad token, Grid down).
func TestHeadlessForgotResetAndVerify(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	// Forgot GET and uniform POST response.
	fg := b.get(webauth.ForgotPath)
	assertHeadlessPage(t, fg, http.StatusOK, "Reset your password", `action="/auth/forgot"`, `autocomplete="username"`)

	fp1 := b.postForm(webauth.ForgotPath, url.Values{"email": {"alice@example.test"}})
	assertHeadlessPage(t, fp1, http.StatusOK, "Check your email", "If there&#39;s a VisiWrite account for alice@example.test")
	fp2 := b.postForm(webauth.ForgotPath, url.Values{"email": {"nobody@example.test"}})
	assertHeadlessPage(t, fp2, http.StatusOK, "Check your email", "If there&#39;s a VisiWrite account for nobody@example.test")

	// Reset GET: invalid vs valid token.
	validToken := "6551812a-a504-453e-b3d7-215a712438ca"
	badGet := b.get("/auth/reset?token=not-a-uuid")
	assertHeadlessPage(t, badGet, http.StatusBadRequest, "That link doesn&#39;t work", `action="/auth/forgot"`)

	goodGet := b.get("/auth/reset?token=" + validToken)
	assertHeadlessPage(t, goodGet, http.StatusOK, "Choose a new password", `action="/auth/reset"`, `name="token" value="`+validToken+`"`, `autocomplete="new-password"`)

	// Reset POST: bad token and short password refused locally without calling Grid.
	hh.issuer.ResetAppCalls()
	badPost := b.postForm(webauth.ResetPath, url.Values{"token": {"bad-token"}, "password": {"a strong password"}})
	assertHeadlessPage(t, badPost, http.StatusBadRequest, "That link doesn&#39;t work")
	shortPost := b.postForm(webauth.ResetPath, url.Values{"token": {validToken}, "password": {"short"}})
	assertHeadlessPage(t, shortPost, http.StatusOK, `role="alert"`, "Use a password of 8 characters or more.", `action="/auth/reset"`)
	if calls := hh.issuer.AppCalls(); len(calls) != 0 {
		t.Fatalf("bad reset token or short password called Grid: %+v", calls)
	}

	// Expired/unknown reset token -> 400 expired screen.
	expiredPost := b.postForm(webauth.ResetPath, url.Values{"token": {validToken}, "password": {"a strong password"}})
	assertHeadlessPage(t, expiredPost, http.StatusBadRequest, "That link has expired", `action="/auth/forgot"`)

	// Valid reset token -> 200 password changed.
	hh.issuer.AddResetToken(validToken)
	okReset := b.postForm(webauth.ResetPath, url.Values{"token": {validToken}, "password": {"a strong password"}})
	assertHeadlessPage(t, okReset, http.StatusOK, "Password changed", "Sign in with your new password.", `action="/auth/login"`)

	// Verify GET: valid token succeeds -> 303 /auth/login?confirmed=1.
	verifyTok := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	hh.issuer.AddVerifyToken(verifyTok)
	hh.issuer.ResetAppCalls()
	vOK := b.get("/auth/verify?token=" + verifyTok)
	if vOK.status != http.StatusSeeOther || vOK.location != "/auth/login?confirmed=1" {
		t.Fatalf("GET /auth/verify valid = %d %q", vOK.status, vOK.location)
	}
	if calls := hh.issuer.AppCalls(); len(calls) != 1 || calls[0].Route != "verify" {
		t.Fatalf("verify calls = %+v", calls)
	}
	confirmed := b.get("/auth/login?confirmed=1")
	assertHeadlessPage(t, confirmed, http.StatusOK, "Your email is confirmed.")

	// Verify GET: malformed token does not call Grid and renders 400 invalid-link page with sign-in form.
	hh.issuer.ResetAppCalls()
	vBad := b.get("/auth/verify?token=../../etc/passwd")
	assertHeadlessPage(t, vBad, http.StatusBadRequest,
		"That link doesn&#39;t work",
		"It may have expired or been used already. Sign in; if your email still needs confirming, you&#39;ll be offered a new link.",
		`action="/auth/login"`,
		`autocomplete="username"`,
		`autocomplete="current-password"`,
	)
	if calls := hh.issuer.AppCalls(); len(calls) != 0 {
		t.Fatalf("malformed verify token called Grid: %+v", calls)
	}

	// Verify GET: unknown/expired/already-used UUID token (Grid 401) renders 400 invalid-link page with sign-in form.
	hh.issuer.ResetAppCalls()
	vUnknown := b.get("/auth/verify?token=" + verifyTok) // already spent
	assertHeadlessPage(t, vUnknown, http.StatusBadRequest,
		"That link doesn&#39;t work",
		"It may have expired or been used already. Sign in; if your email still needs confirming, you&#39;ll be offered a new link.",
		`action="/auth/login"`,
		`autocomplete="username"`,
		`autocomplete="current-password"`,
	)
	if calls := hh.issuer.AppCalls(); len(calls) != 1 || calls[0].Route != "verify" {
		t.Fatalf("unknown verify token calls = %+v, want 1 verify call", calls)
	}

	// Verify GET: Grid 5xx returns 503.
	hh.issuer.SetFault(fixture.ServerError)
	v500 := b.get("/auth/verify?token=" + verifyTok)
	assertHeadlessPage(t, v500, http.StatusServiceUnavailable, "We couldn&#39;t confirm your email", "VisiWrite couldn&#39;t reach the sign-in service.")

	// Verify GET: Grid unreachable (network down) returns 503.
	hh.issuer.SetFault(fixture.None)
	hh.issuerSrv.Close()
	vDown := b.get("/auth/verify?token=" + verifyTok)
	assertHeadlessPage(t, vDown, http.StatusServiceUnavailable, "We couldn&#39;t confirm your email", "VisiWrite couldn&#39;t reach the sign-in service.")
}

// Spec test item 11: Every POST without Origin, with Origin: null, from another
// origin, or with Sec-Fetch-Site: cross-site returns 403 and never calls Grid.
func TestHeadlessPostOriginEnforcement(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	routes := []string{
		webauth.LoginPath,
		webauth.SignupPath,
		webauth.MFAPath,
		webauth.ResendPath,
		webauth.ForgotPath,
		webauth.ResetPath,
		webauth.VerifyPath,
		webauth.CallbackPath,
		webauth.StylesheetPath,
		webauth.LogoutPath,
	}
	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"missing-origin", map[string]string{}},
		{"origin-null", map[string]string{"Origin": "null"}},
		{"other-origin", map[string]string{"Origin": "https://evil.example"}},
		{"cross-site-fetch", map[string]string{"Origin": hh.srv.URL, "Sec-Fetch-Site": "cross-site"}},
	}
	form := url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}}
	for _, route := range routes {
		for _, tc := range cases {
			r := b.doForm(http.MethodPost, route, form, tc.headers)
			if r.status != http.StatusForbidden {
				t.Fatalf("POST %s (%s): status = %d, want 403", route, tc.name, r.status)
			}
		}
	}
	if calls := hh.issuer.AppCalls(); len(calls) != 0 {
		t.Fatalf("rejected POSTs called Grid %d times: %+v", len(calls), calls)
	}
}

// Spec test item 12: Grid receives Basic auth with configured client on every
// call, and X-Turnstile-Token only where listed (login, register, resend, forgot).
func TestHeadlessGridBasicAuthAndTurnstileHeader(t *testing.T) {
	hh := startHeadless(t, nil, nil)
	b := hh.browser()

	resetTok := "11111111-2222-3333-4444-555555555555"
	hh.issuer.AddResetToken(resetTok)

	// 1. login (human check expected)
	step1 := b.postForm(webauth.LoginPath, url.Values{
		"email":                 {"mfa@example.test"},
		"password":              {"mfa-password"},
		"cf-turnstile-response": {"tok-login"},
	})
	if findResponseCookie(step1, "visi_mfa") == nil {
		t.Fatal("expected MFA challenge cookie")
	}

	// 2. mfa (NO Turnstile header even if submitted)
	b.postForm(webauth.MFAPath, url.Values{
		"code":                  {"123456"},
		"cf-turnstile-response": {"should-not-be-sent"},
	})

	// 3. register (human check expected)
	b.postForm(webauth.SignupPath, url.Values{
		"name":                  {"Ada Lovelace"},
		"email":                 {"ada@example.test"},
		"password":              {"long enough pass"},
		"cf-turnstile-response": {"tok-register"},
	})

	// 4. resend (human check expected)
	b.postForm(webauth.ResendPath, url.Values{
		"email":                 {"ada@example.test"},
		"cf-turnstile-response": {"tok-resend"},
	})

	// 5. forgot (human check expected)
	b.postForm(webauth.ForgotPath, url.Values{
		"email":                 {"ada@example.test"},
		"cf-turnstile-response": {"tok-forgot"},
	})

	// 6. reset (NO Turnstile header even if submitted)
	b.postForm(webauth.ResetPath, url.Values{
		"token":                 {resetTok},
		"password":              {"new strong password"},
		"cf-turnstile-response": {"should-not-be-sent"},
	})

	want := []struct {
		route     string
		turnstile string
	}{
		{"login", "tok-login"},
		{"mfa", ""},
		{"register", "tok-register"},
		{"resend", "tok-resend"},
		{"forgot", "tok-forgot"},
		{"reset", ""},
	}
	calls := hh.issuer.AppCalls()
	if len(calls) != len(want) {
		t.Fatalf("recorded %d Grid calls, want %d: %+v", len(calls), len(want), calls)
	}
	for i, w := range want {
		c := calls[i]
		if c.Route != w.route {
			t.Fatalf("call[%d].Route = %q, want %q", i, c.Route, w.route)
		}
		if !c.HasBasic || !c.BasicOK || c.ClientID != testClientID {
			t.Fatalf("call[%d] (%s) bad Basic auth: %+v", i, c.Route, c)
		}
		if c.Turnstile != w.turnstile {
			t.Fatalf("call[%d] (%s) X-Turnstile-Token = %q, want %q", i, c.Route, c.Turnstile, w.turnstile)
		}
	}
}

// Spec test item 13: Identity from headless sign-in equals identity from
// redirect sign-in for the same fixture user.
func TestHeadlessAndRedirectProduceSameIdentity(t *testing.T) {
	var issuerHandler http.Handler = http.NotFoundHandler()
	issuerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(issuerSrv.Close)

	iss, err := fixture.New(issuerSrv.URL, fixture.Client{ID: testClientID, Secret: testSecret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerHandler = iss

	// Redirect app.
	var redirHandler http.Handler = http.NotFoundHandler()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(redirSrv.Close)
	iss.SetRedirectURI(redirSrv.URL + webauth.CallbackPath)

	var redirID, headlessID webauth.Identity
	redirAuth, err := webauth.New(context.Background(), webauth.Config{
		Issuer:       issuerSrv.URL,
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: redirSrv.URL,
	}, webauth.Hooks{
		AfterSignIn: func(s *webauth.Session, _, ret string) string {
			redirID = s.Identity
			return ret
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(redirAuth.Close)
	rmux := http.NewServeMux()
	redirAuth.Routes(rmux)
	redirHandler = rmux

	// Headless app against the same issuer.
	var headHandler http.Handler = http.NotFoundHandler()
	headSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(headSrv.Close)

	headAuth, err := webauth.NewHeadless(context.Background(), webauth.Config{
		Issuer:       issuerSrv.URL,
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: headSrv.URL,
	}, webauth.HeadlessConfig{Product: "VisiWrite"}, webauth.Hooks{
		AfterSignIn: func(s *webauth.Session, _, ret string) string {
			headlessID = s.Identity
			return ret
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(headAuth.Close)
	hmux := http.NewServeMux()
	headAuth.Routes(hmux)
	headHandler = hmux

	// Sign in as alice via redirect flow.
	jar1, _ := cookiejar.New(nil)
	c1 := &http.Client{Jar: jar1, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, err := c1.Get(redirSrv.URL + webauth.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	r2, err := c1.Get(r1.Header.Get("Location") + "&login_hint=alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	r3, err := c1.Get(r2.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()

	// Sign in as alice via headless flow.
	jar2, _ := cookiejar.New(nil)
	c2 := &http.Client{Jar: jar2, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}}
	req, _ := http.NewRequest(http.MethodPost, headSrv.URL+webauth.LoginPath, strings.NewReader(form.Encode()))
	req.Header.Set("Origin", headSrv.URL)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r4, err := c2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r4.Body.Close()
	if r4.StatusCode != http.StatusSeeOther {
		t.Fatalf("headless login status = %d", r4.StatusCode)
	}

	// The same account, apart from the issuer's browser session: only a
	// code redemption carries a sid.
	if redirID.SID == "" || headlessID.SID != "" {
		t.Fatalf("sid: headless %q, redirect %q", headlessID.SID, redirID.SID)
	}
	redirID.SID = ""
	if redirID == (webauth.Identity{}) || headlessID != redirID {
		t.Fatalf("identity mismatch:\nheadless = %+v\nredirect = %+v", headlessID, redirID)
	}
}

// Spec test item 14: Pages: CSP present, Turnstile script only when site key
// is set (and only on human-checked forms), labels and autocomplete present,
// Product shown, no secret in any page or log line (capture Logf).
func TestHeadlessPagesCSPAndNoSecretLeakage(t *testing.T) {
	const (
		secretPass    = "s3cret-p@ssw0rd-never-log"
		secretMFACode = "987654"
		secretReset   = "12345678-1234-1234-1234-123456789abc"
		secretVerify  = "87654321-4321-4321-4321-cba987654321"
		siteKey       = "0x4TEST_SITE_KEY"
	)

	// Part A: Turnstile OFF.
	hhOff := startHeadless(t, nil, func(h *webauth.HeadlessConfig) {
		h.Product = "VisiStaff"
		h.TurnstileSiteKey = ""
		h.Stylesheet = "/static/custom.css"
	})
	bOff := hhOff.browser()

	loginOff := bOff.get(webauth.LoginPath)
	assertHeadlessPage(t, loginOff, http.StatusOK,
		`<title>Sign in · VisiStaff</title>`,
		`New to VisiStaff? Create an account`,
		`<link rel="stylesheet" href="/static/custom.css">`,
		`<label>Email<input`,
		`autocomplete="username"`,
		`<label>Password<input`,
		`autocomplete="current-password"`,
	)
	if strings.Contains(loginOff.body, "challenges.cloudflare.com") || strings.Contains(loginOff.body, "cf-turnstile") {
		t.Fatalf("Turnstile rendered when site key is empty:\n%s", loginOff.body)
	}
	if strings.Contains(loginOff.header.Get("Content-Security-Policy"), "challenges.cloudflare.com") {
		t.Fatalf("CSP includes Cloudflare when Turnstile is off: %q", loginOff.header.Get("Content-Security-Policy"))
	}

	// Part B: Turnstile ON + capture all pages and logs to check zero secret leakage.
	hhOn := startHeadless(t, nil, func(h *webauth.HeadlessConfig) {
		h.Product = "VisiStaff"
		h.TurnstileSiteKey = siteKey
	})
	hhOn.issuer.AddUser("sec", fixture.User{
		Subject:       "sub-sec-1",
		Email:         "sec@example.test",
		Name:          "Secret Test",
		EmailVerified: true,
		Password:      secretPass,
		MFACode:       secretMFACode,
	})
	bOn := hhOn.browser()

	var pages []string

	// Human-checked forms MUST have Turnstile script, widget, and Cloudflare CSP.
	for _, tc := range []struct {
		path  string
		wants []string
	}{
		{webauth.LoginPath, []string{`autocomplete="username"`, `autocomplete="current-password"`}},
		{webauth.SignupPath, []string{`autocomplete="name"`, `autocomplete="email"`, `autocomplete="new-password"`}},
		{webauth.ForgotPath, []string{`autocomplete="username"`}},
	} {
		r := bOn.get(tc.path)
		wants := append([]string{
			`VisiStaff`,
			`https://challenges.cloudflare.com/turnstile/v0/api.js`,
			`data-sitekey="` + siteKey + `"`,
		}, tc.wants...)
		assertHeadlessPage(t, r, http.StatusOK, wants...)
		csp := r.header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src https://challenges.cloudflare.com") ||
			!strings.Contains(csp, "frame-src https://challenges.cloudflare.com") {
			t.Fatalf("%s CSP missing Cloudflare directives: %q", tc.path, csp)
		}
		pages = append(pages, r.body)
	}

	// Confirm/resend page is also human-checked and must render Turnstile when site key is set.
	unver := bOn.postForm(webauth.LoginPath, url.Values{"email": {"carol@example.test"}, "password": {"carol-password"}})
	assertHeadlessPage(t, unver, http.StatusOK,
		`action="/auth/resend"`,
		`https://challenges.cloudflare.com/turnstile/v0/api.js`,
		`data-sitekey="`+siteKey+`"`,
	)
	if csp := unver.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src https://challenges.cloudflare.com") {
		t.Fatalf("resend page CSP missing Cloudflare: %q", csp)
	}
	pages = append(pages, unver.body)

	// Non-human-checked forms (reset, mfa) MUST NOT load Turnstile script even when site key is set.
	resetPage := bOn.get("/auth/reset?token=" + secretReset)
	assertHeadlessPage(t, resetPage, http.StatusOK, `autocomplete="new-password"`, `<label>New password`)
	if strings.Contains(resetPage.body, "challenges.cloudflare.com") || strings.Contains(resetPage.body, "cf-turnstile") {
		t.Fatalf("reset page must not render Turnstile:\n%s", resetPage.body)
	}
	if strings.Contains(resetPage.header.Get("Content-Security-Policy"), "challenges.cloudflare.com") {
		t.Fatalf("reset CSP should not include Cloudflare: %q", resetPage.header.Get("Content-Security-Policy"))
	}

	// Trigger MFA challenge, wrong MFA code, good MFA code, failed login, failed reset, failed verify.
	step1 := bOn.postForm(webauth.LoginPath, url.Values{"email": {"sec@example.test"}, "password": {secretPass}})
	assertHeadlessPage(t, step1, http.StatusOK, `autocomplete="one-time-code"`, `<label>Code from your authenticator app`)
	if strings.Contains(step1.body, "challenges.cloudflare.com") || strings.Contains(step1.body, "cf-turnstile") {
		t.Fatalf("MFA page must not render Turnstile:\n%s", step1.body)
	}
	mfaCookie := findResponseCookie(step1, "visi_mfa")
	if mfaCookie == nil {
		t.Fatal("missing MFA cookie")
	}
	challengeID := mfaCookie.Value
	pages = append(pages, step1.body)

	// Bad MFA code (causes Grid 401 log).
	badMFA := bOn.postForm(webauth.MFAPath, url.Values{"code": {"000000"}})
	pages = append(pages, badMFA.body)

	// Good MFA code -> session cookie.
	step2 := bOn.postForm(webauth.MFAPath, url.Values{"code": {secretMFACode}})
	sessCookie := findResponseCookie(step2, "visi_session")
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}
	rawSessionCookie := sessCookie.Value

	// Wrong login password (causes Grid 401 log).
	wrongLogin := bOn.postForm(webauth.LoginPath, url.Values{"email": {"sec@example.test"}, "password": {secretPass + "-bad"}})
	pages = append(pages, wrongLogin.body)

	// Reset with invalid/expired token (causes Grid 401 log).
	expReset := bOn.postForm(webauth.ResetPath, url.Values{"token": {secretReset}, "password": {secretPass}})
	pages = append(pages, expReset.body)

	// Verify with unknown token (Grid 401 -> 400 page), Grid 500, and Grid unreachable (causes Grid verify logs).
	v401 := bOn.get("/auth/verify?token=" + secretVerify)
	assertHeadlessPage(t, v401, http.StatusBadRequest,
		"That link doesn&#39;t work",
		`action="/auth/login"`,
		`data-sitekey="`+siteKey+`"`,
	)
	pages = append(pages, v401.body)
	hhOn.issuer.SetFault(fixture.ServerError)
	v500 := bOn.get("/auth/verify?token=" + secretVerify)
	pages = append(pages, v500.body)
	hhOn.issuer.SetFault(fixture.None)
	hhOn.issuerSrv.Close()
	vNet := bOn.get("/auth/verify?token=" + secretVerify)
	pages = append(pages, vNet.body)

	// Verify NO secret ever appears in any log line!
	logs := hhOn.recordedLogs()
	if len(logs) == 0 {
		t.Fatal("expected Grid failure logs to be captured")
	}
	logSecrets := []struct {
		name  string
		value string
	}{
		{"password", secretPass},
		{"mfa-code", secretMFACode},
		{"challenge-id", challengeID},
		{"reset-token", secretReset},
		{"verify-token", secretVerify},
		{"client-secret", testSecret},
		{"session-cookie", rawSessionCookie},
	}
	for _, line := range logs {
		for _, s := range logSecrets {
			if strings.Contains(line, s.value) {
				t.Fatalf("log leaked %s: %q", s.name, line)
			}
		}
	}

	// Verify NO secret (password, mfa code, challenge id, verify token, client secret, session cookie)
	// ever appears in any rendered HTML page! (Note: reset GET legitimately embeds its hidden token,
	// so we exclude resetPage from reset-token check and check all other pages.)
	pageSecrets := []struct {
		name  string
		value string
	}{
		{"password", secretPass},
		{"mfa-code", secretMFACode},
		{"challenge-id", challengeID},
		{"verify-token", secretVerify},
		{"client-secret", testSecret},
		{"session-cookie", rawSessionCookie},
	}
	for i, p := range pages {
		for _, s := range pageSecrets {
			if strings.Contains(p, s.value) {
				t.Fatalf("page[%d] leaked %s", i, s.name)
			}
		}
	}
}

func TestHeadlessConfigValidationAndAccountAPI(t *testing.T) {
	// NewHeadless makes NO discovery request (unreachable issuer succeeds at construction).
	a, err := webauth.NewHeadless(context.Background(), webauth.Config{
		Issuer:       "https://unreachable.example",
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: "https://app.example",
		Production:   true,
	}, webauth.HeadlessConfig{Product: "VisiWrite"}, webauth.Hooks{})
	if err != nil {
		t.Fatalf("valid production headless config refused: %v", err)
	}
	a.Close()

	// Invalid configs refused.
	baseCfg := webauth.Config{
		Issuer:       "http://127.0.0.1:9999",
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: "http://127.0.0.1:8080",
	}
	badCases := []struct {
		name string
		cfg  func(*webauth.Config)
		h    func(*webauth.HeadlessConfig)
	}{
		{"missing-product", nil, func(h *webauth.HeadlessConfig) { h.Product = "" }},
		{"bad-stylesheet-url", nil, func(h *webauth.HeadlessConfig) { h.Stylesheet = "https://evil.example/a.css" }},
		{"protocol-relative-stylesheet", nil, func(h *webauth.HeadlessConfig) { h.Stylesheet = "//evil.example/a.css" }},
		{"prod-http-account-api", func(c *webauth.Config) {
			c.Production = true
			c.Issuer = "https://grid.example"
			c.PublicOrigin = "https://app.example"
		}, func(h *webauth.HeadlessConfig) { h.AccountAPI = "http://grid.internal" }},
		{"bad-account-api-scheme", nil, func(h *webauth.HeadlessConfig) { h.AccountAPI = "ftp://127.0.0.1" }},
		{"non-loopback-dev-origin", func(c *webauth.Config) { c.PublicOrigin = "http://app.example" }, nil},
	}
	for _, tc := range badCases {
		cfg := baseCfg
		h := webauth.HeadlessConfig{Product: "VisiWrite"}
		if tc.cfg != nil {
			tc.cfg(&cfg)
		}
		if tc.h != nil {
			tc.h(&h)
		}
		if _, err := webauth.NewHeadless(context.Background(), cfg, h, webauth.Hooks{}); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}

	// Custom AccountAPI routes calls to AccountAPI while Identity.Issuer stays cfg.Issuer.
	var issuerHandler http.Handler = http.NotFoundHandler()
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(apiSrv.Close)
	iss, err := fixture.New(apiSrv.URL, fixture.Client{ID: testClientID, Secret: testSecret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerHandler = iss

	hh := startHeadless(t, func(c *webauth.Config) {
		c.Issuer = "https://logical-issuer.example"
	}, func(h *webauth.HeadlessConfig) {
		h.AccountAPI = apiSrv.URL
	})
	b := hh.browser()
	r := b.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}})
	if r.status != http.StatusSeeOther {
		t.Fatalf("login via AccountAPI = %d %s", r.status, r.body)
	}
	me := b.get("/me")
	if me.fields["issuer"] != "https://logical-issuer.example" || me.fields["subject"] != "sub-alice-7f3a" {
		t.Fatalf("Identity with custom AccountAPI = %v", me.fields)
	}

	// Production headless auth sets __Host-<prefix>_session and __Host-<prefix>_mfa with Secure=true.
	tlsSrv := httptest.NewTLSServer(iss)
	t.Cleanup(tlsSrv.Close)
	prodAuth, err := webauth.NewHeadless(context.Background(), webauth.Config{
		Issuer:       "https://grid.example",
		ClientID:     testClientID,
		ClientSecret: testSecret,
		PublicOrigin: "https://app.example",
		Production:   true,
		CookiePrefix: "write",
		HTTPClient:   tlsSrv.Client(),
	}, webauth.HeadlessConfig{
		Product:    "VisiWrite",
		AccountAPI: tlsSrv.URL,
	}, webauth.Hooks{})
	if err != nil {
		t.Fatalf("production NewHeadless: %v", err)
	}
	t.Cleanup(prodAuth.Close)
	mfaReq := httptest.NewRequest(http.MethodPost, "https://app.example/auth/login",
		strings.NewReader(url.Values{"email": {"mfa@example.test"}, "password": {"mfa-password"}}.Encode()))
	mfaReq.Header.Set("Origin", "https://app.example")
	mfaReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mfaRec := httptest.NewRecorder()
	prodAuth.Login(mfaRec, mfaReq)
	var prodMFA *http.Cookie
	for _, c := range mfaRec.Result().Cookies() {
		if c.Name == "__Host-write_mfa" {
			prodMFA = c
		}
	}
	if prodMFA == nil || !prodMFA.Secure || !prodMFA.HttpOnly || prodMFA.MaxAge != 300 || prodMFA.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected production MFA cookie: %+v", prodMFA)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "https://app.example/auth/login",
		strings.NewReader(url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}}.Encode()))
	loginReq.Header.Set("Origin", "https://app.example")
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	prodAuth.Login(loginRec, loginReq)
	var prodSess *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "__Host-write_session" {
			prodSess = c
		}
	}
	if prodSess == nil || !prodSess.Secure || !prodSess.HttpOnly || prodSess.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected production session cookie: %+v", prodSess)
	}

	// Headless-only handlers called on a redirect Auth return 404 without panicking.
	redir := start(t)
	t.Cleanup(redir.auth.Close)
	for _, fn := range []http.HandlerFunc{
		redir.auth.HandleMFA,
		redir.auth.HandleResend,
		redir.auth.HandleForgot,
		redir.auth.HandleReset,
		redir.auth.HandleVerify,
	} {
		rec := httptest.NewRecorder()
		fn(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("headless handler on redirect Auth returned %d, want 404", rec.Code)
		}
	}
}

func TestCheckAccountAPI(t *testing.T) {
	// Redirect Auth must return an error saying headless mode is required.
	redir := start(t)
	t.Cleanup(redir.auth.Close)
	if err := redir.auth.CheckAccountAPI(context.Background()); err == nil || !strings.Contains(err.Error(), "headless") {
		t.Fatalf("CheckAccountAPI on redirect Auth = %v, want headless-only error", err)
	}

	// Valid credentials against fixture (fixture returns 422 for `"probe"` after Basic auth).
	hh := startHeadless(t, nil, nil)
	if err := hh.auth.CheckAccountAPI(context.Background()); err != nil {
		t.Fatalf("CheckAccountAPI with valid credentials = %v, want nil", err)
	}
	calls := hh.issuer.AppCalls()
	if len(calls) != 1 || calls[0].Method != http.MethodPost || calls[0].Route != "mfa" ||
		!calls[0].HasBasic || !calls[0].BasicOK || calls[0].Turnstile != "" {
		t.Fatalf("unexpected CheckAccountAPI fixture call: %+v", calls)
	}
	if logs := hh.recordedLogs(); len(logs) != 0 {
		t.Fatalf("successful CheckAccountAPI logged unexpectedly: %v", logs)
	}

	// Wrong secret (401) names cause and never includes the secret.
	const badSecret = "super-secret-wrong-value"
	wrongSecretAuth, err := webauth.NewHeadless(context.Background(), webauth.Config{
		Issuer:       hh.issuerSrv.URL,
		ClientID:     testClientID,
		ClientSecret: badSecret,
		PublicOrigin: hh.srv.URL,
	}, webauth.HeadlessConfig{Product: "VisiWrite"}, webauth.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrongSecretAuth.Close)
	err = wrongSecretAuth.CheckAccountAPI(context.Background())
	if err == nil {
		t.Fatal("CheckAccountAPI with wrong secret = nil, want error")
	}
	if !strings.Contains(err.Error(), "settings.trusted_apps") {
		t.Fatalf("401 error does not mention settings.trusted_apps: %v", err)
	}
	if strings.Contains(err.Error(), badSecret) {
		t.Fatalf("401 error leaked client secret: %v", err)
	}

	// Unknown / untrusted client id (401) names cause and never includes the secret.
	wrongClientAuth, err := webauth.NewHeadless(context.Background(), webauth.Config{
		Issuer:       hh.issuerSrv.URL,
		ClientID:     "untrusted-client",
		ClientSecret: testSecret,
		PublicOrigin: hh.srv.URL,
	}, webauth.HeadlessConfig{Product: "VisiWrite"}, webauth.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrongClientAuth.Close)
	err = wrongClientAuth.CheckAccountAPI(context.Background())
	if err == nil || !strings.Contains(err.Error(), "settings.trusted_apps") {
		t.Fatalf("CheckAccountAPI with untrusted client = %v, want trusted_apps error", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("untrusted-client error leaked client secret: %v", err)
	}

	// Grid 5xx returns an error saying Grid could not be reached with the status.
	hh.issuer.SetFault(fixture.ServerError)
	err = hh.auth.CheckAccountAPI(context.Background())
	if err == nil || !strings.Contains(err.Error(), "could not reach") || !strings.Contains(err.Error(), "500") {
		t.Fatalf("CheckAccountAPI on 500 = %v, want unreachable error with status 500", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("500 error leaked client secret: %v", err)
	}

	// Network failure returns an error saying Grid could not be reached.
	hh.issuer.SetFault(fixture.None)
	hh.issuerSrv.Close()
	err = hh.auth.CheckAccountAPI(context.Background())
	if err == nil || !strings.Contains(err.Error(), "could not reach") {
		t.Fatalf("CheckAccountAPI on network failure = %v, want unreachable error", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("network error leaked client secret: %v", err)
	}

	// Verify exact request wire format and that 400, 415 and 422 all return nil.
	for _, status := range []int{http.StatusBadRequest, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity} {
		var (
			gotMethod, gotPath, gotCT, gotTurnstile, gotBody, gotID, gotSecret string
			gotBasic                                                           bool
		)
		probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotCT = r.Header.Get("Content-Type")
			gotTurnstile = r.Header.Get("X-Turnstile-Token")
			gotID, gotSecret, gotBasic = r.BasicAuth()
			raw, _ := io.ReadAll(r.Body)
			gotBody = string(raw)
			w.WriteHeader(status)
		}))
		t.Cleanup(probeSrv.Close)

		a, err := webauth.NewHeadless(context.Background(), webauth.Config{
			Issuer:       probeSrv.URL,
			ClientID:     testClientID,
			ClientSecret: testSecret,
			PublicOrigin: "http://127.0.0.1:8080",
		}, webauth.HeadlessConfig{Product: "VisiWrite"}, webauth.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(a.Close)

		if err := a.CheckAccountAPI(context.Background()); err != nil {
			t.Fatalf("CheckAccountAPI with status %d = %v, want nil", status, err)
		}
		if gotMethod != http.MethodPost || gotPath != "/api/apps/auth/mfa" || gotCT != "application/json" ||
			gotTurnstile != "" || gotBody != `"probe"` || !gotBasic || gotID != testClientID || gotSecret != testSecret {
			t.Fatalf("status %d probe request mismatch: method=%q path=%q ct=%q turnstile=%q body=%q basic=%v id=%q",
				status, gotMethod, gotPath, gotCT, gotTurnstile, gotBody, gotBasic, gotID)
		}
	}
}
