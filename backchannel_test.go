package webauth_test

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
)

// postLogout posts a logout token as the issuer does: no cookie, no Origin.
func (h *harness) postLogout(token string) (int, http.Header) {
	h.t.Helper()
	res, err := http.PostForm(h.srv.URL+webauth.BackchannelLogoutPath, url.Values{"logout_token": {token}})
	if err != nil {
		h.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode, res.Header
}

// me is the browser's session as the app sees it: id, subject and sid.
func (b *browser) me() (id, sub, sid string, ok bool) {
	b.t.Helper()
	r := b.get("/me")
	if r.status != http.StatusOK {
		return "", "", "", false
	}
	return r.fields["id"].(string), r.fields["subject"].(string), r.fields["sid"].(string), true
}

func signedInAs(t *testing.T, h *harness, user string) (*browser, string, string) {
	t.Helper()
	b := h.browser()
	b.signIn(webauth.LoginPath, user)
	id, _, sid, ok := b.me()
	if !ok || sid == "" {
		t.Fatalf("%s: signed in %v, sid %q", user, ok, sid)
	}
	return b, id, sid
}

func TestBackchannelLogoutBySID(t *testing.T) {
	h := start(t)
	alice1, id1, sid1 := signedInAs(t, h, "alice")
	alice2, _, sid2 := signedInAs(t, h, "alice")
	bob, _, _ := signedInAs(t, h, "bob")
	if sid1 == sid2 {
		t.Fatal("two browsers share a sid")
	}
	if !h.auth.Valid(id1) { // and now cached
		t.Fatal("session not valid before logout")
	}

	status, header := h.postLogout(h.issuer.SignLogoutToken(h.issuer.LogoutClaims("sub-alice-7f3a", sid1)))
	if status != http.StatusOK || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("logout: %d, Cache-Control %q", status, header.Get("Cache-Control"))
	}
	if _, _, _, ok := alice1.me(); ok {
		t.Fatal("the browser that signed out is still signed in")
	}
	if h.auth.Valid(id1) {
		t.Fatal("Valid still honours the ended session from its cache")
	}
	if _, _, _, ok := alice2.me(); !ok {
		t.Fatal("alice's other browser was signed out")
	}
	if _, _, _, ok := bob.me(); !ok {
		t.Fatal("bob was signed out")
	}

	// sid alone (no sub) is enough.
	if status, _ := h.postLogout(h.issuer.SignLogoutToken(h.issuer.LogoutClaims("", sid2))); status != http.StatusOK {
		t.Fatalf("sid-only logout: %d", status)
	}
	if _, _, _, ok := alice2.me(); ok {
		t.Fatal("sid-only logout left the session")
	}
}

func TestBackchannelLogoutBySubject(t *testing.T) {
	h := start(t)
	alice1, _, _ := signedInAs(t, h, "alice")
	alice2, _, _ := signedInAs(t, h, "alice")
	bob, _, _ := signedInAs(t, h, "bob")
	if status, _ := h.postLogout(h.issuer.SignLogoutToken(h.issuer.LogoutClaims("sub-alice-7f3a", ""))); status != http.StatusOK {
		t.Fatalf("logout: %d", status)
	}
	for i, b := range []*browser{alice1, alice2} {
		if _, _, _, ok := b.me(); ok {
			t.Fatalf("alice's browser %d is still signed in", i+1)
		}
	}
	if _, _, _, ok := bob.me(); !ok {
		t.Fatal("bob was signed out")
	}
}

func TestBackchannelLogoutRefusesBadTokens(t *testing.T) {
	h := start(t)
	b, _, sid := signedInAs(t, h, "alice")
	valid := func() map[string]any { return h.issuer.LogoutClaims("sub-alice-7f3a", sid) }
	now := h.clock.Now()
	cases := map[string]string{
		"wrong-aud": h.issuer.SignLogoutToken(with(valid(), "aud", "another-client")),
		"wrong-iss": h.issuer.SignLogoutToken(with(valid(), "iss", h.issuer.URL+"/other")),
		"typ-jwt":   h.issuer.SignToken(valid(), "JWT", true),
		"expired": h.issuer.SignLogoutToken(with(with(valid(), "iat", now.Add(-5*time.Minute).Unix()),
			"exp", now.Add(-3*time.Minute).Unix())),
		"future-iat":    h.issuer.SignLogoutToken(with(with(valid(), "iat", now.Add(10*time.Minute).Unix()), "exp", now.Add(12*time.Minute).Unix())),
		"no-iat":        h.issuer.SignLogoutToken(without(valid(), "iat")),
		"bad-signature": h.issuer.SignToken(valid(), "logout+jwt", false),
		"nonce":         h.issuer.SignLogoutToken(with(valid(), "nonce", "n")),
		"no-event":      h.issuer.SignLogoutToken(with(valid(), "events", map[string]any{"other": map[string]any{}})),
		"event-not-obj": h.issuer.SignLogoutToken(with(valid(), "events", map[string]any{fixture.BackchannelLogoutEvent: "yes"})),
		"no-sub-or-sid": h.issuer.SignLogoutToken(without(without(valid(), "sub"), "sid")),
		"no-jti":        h.issuer.SignLogoutToken(without(valid(), "jti")),
		"not-a-jwt":     "garbage",
		"empty":         "",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			if status, header := h.postLogout(token); status != http.StatusBadRequest || header.Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, Cache-Control %q", status, header.Get("Cache-Control"))
			}
			if _, _, _, ok := b.me(); !ok {
				t.Fatal("a refused token signed the browser out")
			}
		})
	}
	h.mu.Lock()
	n := len(h.logouts)
	h.mu.Unlock()
	if n != 0 {
		t.Fatalf("the hook ran %d times for refused tokens", n)
	}

	t.Run("get", func(t *testing.T) {
		if r := b.get(webauth.BackchannelLogoutPath); r.status != http.StatusMethodNotAllowed {
			t.Fatalf("GET: %d", r.status)
		}
	})
}

func TestBackchannelLogoutReplayAndRetry(t *testing.T) {
	h := start(t)
	signedInAs(t, h, "alice")
	token := h.issuer.SignLogoutToken(h.issuer.LogoutClaims("sub-alice-7f3a", ""))

	// The app could not end the sessions: 500, so the issuer tries again,
	// and that try is not taken for a replay.
	h.mu.Lock()
	h.logoutErr = errors.New("database down")
	h.mu.Unlock()
	if status, _ := h.postLogout(token); status != http.StatusInternalServerError {
		t.Fatalf("failing hook: %d", status)
	}
	h.mu.Lock()
	h.logoutErr = nil
	h.mu.Unlock()
	if status, _ := h.postLogout(token); status != http.StatusOK {
		t.Fatalf("retry: %d", status)
	}
	// The same jti again is a replay.
	if status, _ := h.postLogout(token); status != http.StatusBadRequest {
		t.Fatalf("replay: %d", status)
	}
	h.mu.Lock()
	logouts := strings.Join(h.logouts, "|")
	h.mu.Unlock()
	if logouts != "sub-alice-7f3a |sub-alice-7f3a " {
		t.Fatalf("hook calls %q", logouts)
	}
}

func with(claims map[string]any, k string, v any) map[string]any {
	claims[k] = v
	return claims
}

func without(claims map[string]any, k string) map[string]any {
	delete(claims, k)
	return claims
}
