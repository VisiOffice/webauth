package webauth_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
)

// startSuite is a headless app with suite sign-in on, its callback
// registered with the fixture issuer.
func startSuite(t *testing.T) *headlessHarness {
	t.Helper()
	hh := startHeadless(t, nil, func(h *webauth.HeadlessConfig) { h.SuiteSignIn = true })
	hh.issuer.SetRedirectURI(hh.auth.Callback())
	return hh
}

// follow fetches an absolute or app-relative URL and follows redirects
// across the app and the issuer, as a browser would, returning the last
// response and every URL visited.
func (b *headlessBrowser) follow(start string) (response, []string) {
	b.t.Helper()
	next := start
	var seen []string
	for hop := 0; hop < 12; hop++ {
		if strings.HasPrefix(next, "/") {
			next = b.hh.srv.URL + next
		}
		seen = append(seen, next)
		req, _ := http.NewRequest(http.MethodGet, next, nil)
		res, err := b.client.Do(req)
		if err != nil {
			b.t.Fatalf("GET %s: %v", next, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusFound {
			return response{status: res.StatusCode, header: res.Header}, seen
		}
		loc, _ := res.Location()
		next = loc.String()
	}
	b.t.Fatalf("too many redirects: %v", seen)
	return response{}, nil
}

func (b *headlessBrowser) setIssuerCookie(name, value string) {
	u, _ := url.Parse(b.hh.issuerSrv.URL)
	b.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

func (b *headlessBrowser) issuerCookie(name string) string {
	u, _ := url.Parse(b.hh.issuerSrv.URL)
	for _, c := range b.jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func visited(seen []string, path string) bool {
	for _, s := range seen {
		if u, _ := url.Parse(s); u != nil && u.Path == path {
			return true
		}
	}
	return false
}

// Signed out everywhere: the quick check comes back with login_required and
// the app's own sign-in page shows, once; it is not asked again.
func TestSuiteQuickCheckSignedOut(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	last, seen := b.follow("/auth/login?return=%2Fd%2Fplans")
	if last.status != 200 || !visited(seen, "/oidc/authorize") || !strings.HasSuffix(seen[len(seen)-1], "/auth/login?return=%2Fd%2Fplans") {
		t.Fatalf("status %d via %v", last.status, seen)
	}
	authorize, _ := url.Parse(seen[1])
	if authorize.Query().Get("prompt") != "none" {
		t.Fatalf("authorize %v", authorize)
	}
	// The next visit shows the form at once.
	if again := b.get("/auth/login"); again.status != 200 || !strings.Contains(again.body, `name="password"`) {
		t.Fatalf("second visit %d", again.status)
	}
	for _, l := range hh.recordedLogs() {
		if strings.Contains(l, "login_required") {
			t.Fatalf("an ordinary signed-out check was logged: %q", l)
		}
	}
}

// Signed in on the issuer: the quick check signs the person in here with no
// form, and lands where they were going.
func TestSuiteQuickCheckSignedIn(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	b.setIssuerCookie(fixture.SuiteCookie, hh.issuer.SignInSuite("alice"))
	last, seen := b.follow("/auth/login?return=%2Fd%2Fplans")
	if !strings.HasSuffix(seen[len(seen)-1], "/d/plans") || last.status == 200 && visited(seen[1:], "/auth/login") {
		t.Fatalf("status %d via %v", last.status, seen)
	}
	me := b.get("/me")
	if me.status != 200 || me.fields["subject"] != "sub-alice-7f3a" {
		t.Fatalf("/me = %d %v", me.status, me.fields)
	}
}

// A sign-in on the app's own page is passed on to the issuer in the same
// browser, and the browser still lands where it was going.
func TestSuiteHandoffAfterSignIn(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	login := b.postForm(webauth.LoginPath, url.Values{
		"email": {"alice@example.test"}, "password": {"alice-password"}, "return": {"/d/plans?v=2"},
	})
	if login.status != http.StatusSeeOther || !strings.HasPrefix(login.location, hh.issuerSrv.URL+"/oidc/handoff?") {
		t.Fatalf("login = %d %q", login.status, login.location)
	}
	_, seen := b.follow(login.location)
	if !strings.HasSuffix(seen[len(seen)-1], "/d/plans?v=2") || !visited(seen, webauth.HandoffPath) || !visited(seen, "/oidc/handoff/finish") {
		t.Fatalf("hand-off went %v", seen)
	}
	if who := hh.issuer.SuiteUser(b.issuerCookie(fixture.SuiteCookie)); who != "alice" {
		t.Fatalf("issuer session is %q", who)
	}
	if me := b.get("/me"); me.status != 200 {
		t.Fatalf("/me = %d", me.status)
	}
	calls := 0
	for _, c := range hh.issuer.AppCalls() {
		if c.Route == "handoff" && c.BasicOK {
			calls++
		}
	}
	if calls != 1 {
		t.Fatalf("%d hand-off calls", calls)
	}
}

// /auth/handoff does nothing unless it directly follows a sign-in here, and
// a refused hand-off still continues into the app.
func TestSuiteHandoffGuards(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	// Signed in, but no sign-in just happened on this browser.
	b.setIssuerCookie(fixture.SuiteCookie, hh.issuer.SignInSuite("alice"))
	b.follow("/auth/login")
	hh.issuer.ResetAppCalls()
	challenge := strings.Repeat("A", 43)
	direct := b.get(webauth.HandoffPath + "?next=%2Fd%2Fx&handoff_challenge=" + challenge)
	if direct.status != http.StatusSeeOther || direct.location != "/d/x" || len(hh.issuer.AppCalls()) != 0 {
		t.Fatalf("unprompted hand-off = %d %q, %d calls", direct.status, direct.location, len(hh.issuer.AppCalls()))
	}
	// An unsafe next never leaves the app.
	if r := b.get(webauth.HandoffPath + "?next=https%3A%2F%2Fevil.example%2F"); r.location != "/" {
		t.Fatalf("unsafe next = %q", r.location)
	}
	// Right after a sign-in, but Grid refuses the challenge: on into the app.
	other := hh.browser()
	login := other.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}})
	if !strings.Contains(login.location, "/oidc/handoff?") {
		t.Fatalf("login = %q", login.location)
	}
	refused := other.get(webauth.HandoffPath + "?next=%2Fd%2Fy&handoff_challenge=short")
	if refused.status != http.StatusSeeOther || refused.location != "/d/y" {
		t.Fatalf("refused hand-off = %d %q", refused.status, refused.location)
	}
}

// Logout ends the app session, keeps this browser from being signed straight
// back in, and names the issuer page that ends the suite session.
func TestSuiteSignOut(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	b.follow(b.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}}).location)
	out := b.postForm(webauth.LogoutPath, nil)
	signOut, _ := out.fields["signOut"].(string)
	if out.status != 200 || !strings.HasPrefix(signOut, hh.issuerSrv.URL+"/oidc/signout?") {
		t.Fatalf("logout = %d %v", out.status, out.fields)
	}
	// Even before the page goes there, the login page does not quick-check.
	if r := b.get(webauth.LoginPath); r.status != 200 {
		t.Fatalf("login after logout = %d %q", r.status, r.location)
	}
	_, seen := b.follow(signOut)
	if seen[len(seen)-1] != hh.srv.URL+"/" || hh.issuer.SuiteUser(b.issuerCookie(fixture.SuiteCookie)) != "" {
		t.Fatalf("sign-out went %v", seen)
	}
}

// The hand-off answer's sid (Grid #165) is kept with the session, so
// signing that browser out anywhere in the suite ends this session too.
func TestSuiteHandoffKeepsTheIssuerSID(t *testing.T) {
	hh := startSuite(t)
	b := hh.browser()
	login := b.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}})
	b.follow(login.location)
	sid := hh.issuer.SuiteSID(b.issuerCookie(fixture.SuiteCookie))
	me := b.get("/me")
	if sid == "" || me.status != 200 || me.fields["sid"] != sid {
		t.Fatalf("issuer sid %q, session %d %v", sid, me.status, me.fields["sid"])
	}
	other := hh.browser()
	other.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}})

	res, err := http.PostForm(hh.srv.URL+webauth.BackchannelLogoutPath,
		url.Values{"logout_token": {hh.issuer.LogoutToken("sub-alice-7f3a", sid, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if me := b.get("/me"); me.status != http.StatusUnauthorized {
		t.Fatalf("after the issuer's logout: /me = %d", me.status)
	}
	if me := other.get("/me"); me.status != 200 {
		t.Fatalf("alice's other browser: /me = %d", me.status)
	}
}

// An issuer whose hand-off answer has no sid: the sign-in still works, with
// no sid kept.
func TestSuiteHandoffWithoutSID(t *testing.T) {
	hh := startSuite(t)
	hh.issuer.SetFault(fixture.NoSID)
	b := hh.browser()
	login := b.postForm(webauth.LoginPath, url.Values{"email": {"alice@example.test"}, "password": {"alice-password"}})
	_, seen := b.follow(login.location)
	if !visited(seen, "/oidc/handoff/finish") {
		t.Fatalf("hand-off went %v", seen)
	}
	if me := b.get("/me"); me.status != 200 || me.fields["sid"] != "" {
		t.Fatalf("/me = %d, sid %v", me.status, me.fields["sid"])
	}
}
