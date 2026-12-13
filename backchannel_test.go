package webauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
)

// postLogout posts a logout token to the app as the issuer does: a form, no
// cookie, no Origin.
func (h *harness) postLogout(token string) response {
	h.t.Helper()
	res, err := http.PostForm(h.srv.URL+webauth.BackchannelLogoutPath, url.Values{"logout_token": {token}})
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	return response{status: res.StatusCode, header: res.Header}
}

func (h *harness) endedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.ended)
}

// signedInWithSID signs a new browser in as user and returns it with the
// sid the issuer gave that sign-in.
func (h *harness) signedInWithSID(user string) (*browser, string) {
	h.t.Helper()
	b := h.browser()
	b.signIn("/auth/login", user)
	if !b.signedIn() {
		h.t.Fatalf("%s did not sign in", user)
	}
	sid := h.issuer.LastSID()
	if sid == "" {
		h.t.Fatal("the fixture issued no sid")
	}
	return b, sid
}

func TestBackchannelLogoutEndsOnlyThatSignIn(t *testing.T) {
	h := start(t)
	alice1, sid1 := h.signedInWithSID("alice")
	alice2, sid2 := h.signedInWithSID("alice")
	bob, _ := h.signedInWithSID("bob")
	if sid1 == sid2 {
		t.Fatal("two sign-ins got the same sid")
	}
	before := h.endedCount()

	token := h.issuer.LogoutToken("sub-alice-7f3a", sid1, nil)
	r := h.postLogout(token)
	if r.status != http.StatusOK || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("logout token: %d, Cache-Control %q", r.status, r.header.Get("Cache-Control"))
	}
	if alice1.signedIn() {
		t.Fatal("the session from that sid is still signed in")
	}
	if !alice2.signedIn() || !bob.signedIn() {
		t.Fatal("a session from another sign-in was ended")
	}
	if got := h.endedCount() - before; got != 1 {
		t.Fatalf("SessionEnded ran %d times, want 1", got)
	}
	if r := h.postLogout(token); r.status != http.StatusBadRequest {
		t.Fatalf("replayed jti: %d, want 400", r.status)
	}
}

func TestBackchannelLogoutWithoutSIDEndsEverySessionOfSubject(t *testing.T) {
	h := start(t)
	alice1, _ := h.signedInWithSID("alice")
	alice2, _ := h.signedInWithSID("alice")
	bob, _ := h.signedInWithSID("bob")
	if r := h.postLogout(h.issuer.LogoutToken("sub-alice-7f3a", "", nil)); r.status != http.StatusOK {
		t.Fatalf("no-sid token: %d", r.status)
	}
	if alice1.signedIn() || alice2.signedIn() {
		t.Fatal("an alice session survived a no-sid logout")
	}
	if !bob.signedIn() {
		t.Fatal("bob was signed out")
	}
}

func TestBackchannelLogoutSIDAndSubMustBothMatch(t *testing.T) {
	h := start(t)
	alice, sid := h.signedInWithSID("alice")
	if r := h.postLogout(h.issuer.LogoutToken("sub-bob-2c91", sid, nil)); r.status != http.StatusOK {
		t.Fatalf("token: %d", r.status)
	}
	if !alice.signedIn() {
		t.Fatal("a token for bob's sub ended alice's session")
	}
	// sid alone is enough.
	if r := h.postLogout(h.issuer.LogoutToken("", sid, nil)); r.status != http.StatusOK {
		t.Fatalf("sid-only token: %d", r.status)
	}
	if alice.signedIn() {
		t.Fatal("a sid-only token left the session")
	}
}

func TestBackchannelLogoutRefusals(t *testing.T) {
	h := start(t)
	alice, sid := h.signedInWithSID("alice")
	now := time.Now()
	cases := map[string]func(*fixture.LogoutTokenParts){
		"wrong aud":         func(p *fixture.LogoutTokenParts) { p.Claims["aud"] = "another-client" },
		"wrong iss":         func(p *fixture.LogoutTokenParts) { p.Claims["iss"] = h.issuer.URL + "/other" },
		"typ JWT":           func(p *fixture.LogoutTokenParts) { p.Headers["typ"] = "JWT" },
		"no typ":            func(p *fixture.LogoutTokenParts) { delete(p.Headers, "typ") },
		"expired":           func(p *fixture.LogoutTokenParts) { p.Claims["exp"] = now.Add(-2 * time.Minute).Unix() },
		"no exp":            func(p *fixture.LogoutTokenParts) { delete(p.Claims, "exp") },
		"iat in the future": func(p *fixture.LogoutTokenParts) { p.Claims["iat"] = now.Add(5 * time.Minute).Unix() },
		"iat too old":       func(p *fixture.LogoutTokenParts) { p.Claims["iat"] = now.Add(-time.Hour).Unix() },
		"bad signature":     func(p *fixture.LogoutTokenParts) { p.UseOtherKey = true },
		"nonce":             func(p *fixture.LogoutTokenParts) { p.Claims["nonce"] = "n" },
		"no events":         func(p *fixture.LogoutTokenParts) { delete(p.Claims, "events") },
		"other event": func(p *fixture.LogoutTokenParts) {
			p.Claims["events"] = map[string]any{"http://example.test/other": map[string]any{}}
		},
		"event not an object": func(p *fixture.LogoutTokenParts) {
			p.Claims["events"] = map[string]any{"http://schemas.openid.net/event/backchannel-logout": "yes"}
		},
		"no sub or sid": func(p *fixture.LogoutTokenParts) { delete(p.Claims, "sub"); delete(p.Claims, "sid") },
		"no jti":        func(p *fixture.LogoutTokenParts) { delete(p.Claims, "jti") },
	}
	for name, edit := range cases {
		if r := h.postLogout(h.issuer.LogoutToken("sub-alice-7f3a", sid, edit)); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, r.status)
		}
	}
	for name, raw := range map[string]string{"not a JWT": "nope", "empty": ""} {
		if r := h.postLogout(raw); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, r.status)
		}
	}
	if !alice.signedIn() {
		t.Fatal("a refused token ended the session")
	}
	// A GET is not a notice.
	if r := alice.get(webauth.BackchannelLogoutPath); r.status != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d, want 405", r.status)
	}
	// The media-type spelling of typ is accepted, in any case.
	ok := h.issuer.LogoutToken("sub-alice-7f3a", sid, func(p *fixture.LogoutTokenParts) { p.Headers["typ"] = "Application/Logout+JWT" })
	if r := h.postLogout(ok); r.status != http.StatusOK {
		t.Fatalf("typ application/logout+jwt: %d, want 200", r.status)
	}
	if alice.signedIn() {
		t.Fatal("the session survived a valid token")
	}
}

func TestBackchannelLogoutFromIssuerSignOut(t *testing.T) {
	h := start(t)
	h.issuer.SetBackchannelLogoutURI(h.srv.URL + webauth.BackchannelLogoutPath)
	b := h.browser()
	issuerURL, _ := url.Parse(h.issuer.URL)
	suite := h.issuer.SignInSuite("alice")
	b.jar.SetCookies(issuerURL, []*http.Cookie{{Name: fixture.SuiteCookie, Value: suite, Path: "/"}})
	b.signIn("/auth/login", "alice")
	if !b.signedIn() || h.issuer.LastSID() != h.issuer.SuiteSID(suite) {
		t.Fatalf("sign-in did not carry the suite sid: last %q suite %q", h.issuer.LastSID(), h.issuer.SuiteSID(suite))
	}
	other, _ := h.signedInWithSID("alice")
	// The browser signs out at the issuer; the issuer notifies the app.
	b.get(h.issuer.URL + "/oidc/signout")
	if b.signedIn() {
		t.Fatal("signing out at the issuer left this app's session")
	}
	if !other.signedIn() {
		t.Fatal("another browser's session was ended")
	}
}

func TestSuiteSignOutSendsTheBrowserToTheIssuer(t *testing.T) {
	h := start(t, func(c *webauth.Config) { c.SuiteSignOut = true })
	b := h.browser()
	b.signIn("/auth/login", "alice")
	want := h.auth.SuiteSignOutURL()
	u, err := url.Parse(want)
	if err != nil || u.Path != "/oidc/signout" || u.Query().Get("client_id") != testClientID || u.Query().Get("return_to") != h.srv.URL+"/" {
		t.Fatalf("SuiteSignOutURL = %q", want)
	}
	r := b.post(webauth.LogoutPath)
	if r.status != http.StatusOK || r.fields["signOut"] != want || b.signedIn() {
		t.Fatalf("fetch logout: %d %v", r.status, r.fields)
	}

	b.signIn("/auth/login", "alice")
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+webauth.LogoutPath, strings.NewReader(""))
	req.Header.Set("Origin", h.srv.URL)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != want || b.signedIn() {
		t.Fatalf("form logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Without SuiteSignOut, logout stays 204.
	plain := start(t)
	pb := plain.browser()
	pb.signIn("/auth/login", "alice")
	if r := pb.post(webauth.LogoutPath); r.status != http.StatusNoContent {
		t.Fatalf("default logout: %d, want 204", r.status)
	}
}

// flakyStore fails EndSessions once.
type flakyStore struct {
	*webauth.MemoryStore
	mu   sync.Mutex
	fail bool
}

func (f *flakyStore) EndSessions(ctx context.Context, issuer, subject, sid string) ([]*webauth.Session, error) {
	f.mu.Lock()
	fail := f.fail
	f.fail = false
	f.mu.Unlock()
	if fail {
		return nil, errors.New("database down")
	}
	return f.MemoryStore.EndSessions(ctx, issuer, subject, sid)
}

func TestBackchannelLogoutStoreFailureIsRetried(t *testing.T) {
	store := &flakyStore{MemoryStore: webauth.NewMemoryStore(), fail: true}
	h := start(t, func(c *webauth.Config) { c.Sessions = store })
	alice, sid := h.signedInWithSID("alice")
	token := h.issuer.LogoutToken("sub-alice-7f3a", sid, nil)
	if r := h.postLogout(token); r.status != http.StatusInternalServerError {
		t.Fatalf("store failure: %d, want 500", r.status)
	}
	// The issuer retries the same token; its jti was not spent.
	if r := h.postLogout(token); r.status != http.StatusOK {
		t.Fatalf("retry: %d, want 200", r.status)
	}
	if alice.signedIn() {
		t.Fatal("the retry left the session")
	}
}

// A store without EndSessions answers 501, so the issuer keeps retrying
// rather than believing the sessions ended.
type plainStore struct{ inner *webauth.MemoryStore }

func (p plainStore) Get(ctx context.Context, id string) (*webauth.Session, error) {
	return p.inner.Get(ctx, id)
}
func (p plainStore) Put(ctx context.Context, s *webauth.Session) error { return p.inner.Put(ctx, s) }
func (p plainStore) Delete(ctx context.Context, id string) (*webauth.Session, error) {
	return p.inner.Delete(ctx, id)
}
func (p plainStore) DeleteExpired(ctx context.Context, now time.Time) error {
	return p.inner.DeleteExpired(ctx, now)
}

func TestBackchannelLogoutNeedsASessionEnder(t *testing.T) {
	h := start(t, func(c *webauth.Config) { c.Sessions = plainStore{webauth.NewMemoryStore()} })
	_, sid := h.signedInWithSID("alice")
	if r := h.postLogout(h.issuer.LogoutToken("sub-alice-7f3a", sid, nil)); r.status != http.StatusNotImplemented {
		t.Fatalf("store without EndSessions: %d, want 501", r.status)
	}
}
