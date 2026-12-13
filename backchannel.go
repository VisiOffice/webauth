package webauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// The events claim member that marks a back-channel logout token.
const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

const (
	// logoutTokenSkew is how far iat may be ahead of, and exp behind, this
	// server's clock.
	logoutTokenSkew = 30 * time.Second
	// logoutTokenMaxAge bounds how old iat may be, whatever exp says.
	logoutTokenMaxAge = 10 * time.Minute
	// maxSeenJTIs bounds the replay cache. When it is full, new tokens are
	// answered 503 so the issuer retries once older entries have expired.
	maxSeenJTIs = 10000
	// maxLogoutBody bounds the form a logout notice may post.
	maxLogoutBody = 64 << 10
)

// SuiteSignOutURL is the issuer page that ends the shared suite sign-in and
// returns the browser to this app's start page (PublicOrigin + "/"). The
// issuer then sends a back-channel logout to every app the browser signed in
// to. Use it as the place to go after HandleLogout ends this app's session.
func (a *Auth) SuiteSignOutURL() string { return a.suiteSignOut() }

// logoutClaims are the members of a logout token webauth reads.
type logoutClaims struct {
	Issuer   string                     `json:"iss"`
	Audience audience                   `json:"aud"`
	IssuedAt *json.Number               `json:"iat"`
	Expiry   *json.Number               `json:"exp"`
	JTI      string                     `json:"jti"`
	Subject  string                     `json:"sub"`
	SID      string                     `json:"sid"`
	Events   map[string]json.RawMessage `json:"events"`
	Nonce    *json.RawMessage           `json:"nonce"`
}

// audience is aud as a string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

func numericDate(n *json.Number) (time.Time, bool) {
	if n == nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// HandleBackchannelLogout is POST /auth/backchannel-logout: OpenID Connect
// Back-Channel Logout 1.0. The issuer posts a form with logout_token; the
// token is the credential, so no cookie or CSRF check applies.
//
// A token that verifies ends this app's sessions from that issuer sign-in
// (sid), or every session of that subject when it carries no sid, calls
// Hooks.SessionEnded for each, and is answered 200. A token that does not
// verify is answered 400. A store failure is answered 500 so the issuer
// retries. The session store must implement SessionEnder.
func (a *Auth) HandleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	NoStore(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ender, ok := a.sessions.(SessionEnder)
	if !ok || a.logoutKeys == nil {
		a.cfg.Logf("webauth: back-channel logout is not available: the session store cannot end sessions by sign-in, or discovery gave no jwks_uri")
		http.Error(w, "back-channel logout is not available", http.StatusNotImplemented)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoutBody)
	if err := r.ParseForm(); err != nil {
		a.refuseLogout(w, "the form is unreadable")
		return
	}
	raw := r.PostForm.Get("logout_token")
	if raw == "" || len(r.PostForm["logout_token"]) != 1 {
		a.refuseLogout(w, "logout_token is missing or repeated")
		return
	}
	claims, why := a.verifyLogoutToken(r.Context(), raw)
	if why != "" {
		a.refuseLogout(w, why)
		return
	}
	now := a.cfg.Now()
	exp, _ := numericDate(claims.Expiry)
	switch a.claimJTI(claims.JTI, exp, now) {
	case jtiSeen:
		a.refuseLogout(w, "the jti was already used")
		return
	case jtiFull:
		a.cfg.Logf("webauth: back-channel logout: replay cache full")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	ended, err := ender.EndSessions(r.Context(), claims.Issuer, claims.Subject, claims.SID)
	if err != nil {
		// Let the issuer retry the same token.
		a.releaseJTI(claims.JTI)
		a.cfg.Logf("webauth: back-channel logout: ending sessions failed: %v", err)
		http.Error(w, "could not end sessions", http.StatusInternalServerError)
		return
	}
	for _, s := range ended {
		a.invalidateValid(s.ID)
		if a.hooks.SessionEnded != nil {
			a.hooks.SessionEnded(s)
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (a *Auth) refuseLogout(w http.ResponseWriter, why string) {
	a.cfg.Logf("webauth: back-channel logout refused: %s", why)
	http.Error(w, "invalid logout token", http.StatusBadRequest)
}

// verifyLogoutToken checks a logout token as Back-Channel Logout 1.0 section
// 2.6 asks, and returns its claims, or why it was refused.
func (a *Auth) verifyLogoutToken(ctx context.Context, raw string) (*logoutClaims, string) {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, "not an RS256 JWS"
	}
	if len(jws.Signatures) != 1 {
		return nil, "not exactly one signature"
	}
	typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string)
	if t := strings.ToLower(typ); t != "logout+jwt" && t != "application/logout+jwt" {
		return nil, "the header typ is not logout+jwt"
	}
	// The issuer's published keys; RemoteKeySet refetches on an unknown kid.
	payload, err := a.logoutKeys.VerifySignature(ctx, raw)
	if err != nil {
		return nil, "the signature did not verify"
	}
	var c logoutClaims
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return nil, "the claims are unreadable"
	}
	if c.Issuer != a.cfg.Issuer {
		return nil, "iss is not the issuer"
	}
	if !contains(c.Audience, a.cfg.ClientID) {
		return nil, "aud does not name this client"
	}
	now := a.cfg.Now()
	iat, ok := numericDate(c.IssuedAt)
	if !ok || iat.After(now.Add(logoutTokenSkew)) || iat.Before(now.Add(-logoutTokenMaxAge)) {
		return nil, "iat is missing, in the future or too old"
	}
	exp, ok := numericDate(c.Expiry)
	if !ok || !now.Before(exp.Add(logoutTokenSkew)) {
		return nil, "exp is missing or passed"
	}
	if c.JTI == "" {
		return nil, "jti is missing"
	}
	if c.Nonce != nil {
		return nil, "a logout token must not carry a nonce"
	}
	ev, ok := c.Events[backchannelLogoutEvent]
	if !ok {
		return nil, "events has no back-channel logout member"
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(ev, &obj) != nil || obj == nil {
		return nil, "the back-channel logout event is not a JSON object"
	}
	if c.Subject == "" && c.SID == "" {
		return nil, "neither sub nor sid is present"
	}
	return &c, ""
}

type jtiResult int

const (
	jtiNew jtiResult = iota
	jtiSeen
	jtiFull
)

// claimJTI records jti until it can no longer be replayed: its exp plus the
// clock skew, and at least logoutTokenMaxAge from now.
func (a *Auth) claimJTI(jti string, exp, now time.Time) jtiResult {
	until := exp.Add(logoutTokenSkew)
	if min := now.Add(logoutTokenMaxAge); until.Before(min) {
		until = min
	}
	a.jtiMu.Lock()
	defer a.jtiMu.Unlock()
	for k, t := range a.jtis {
		if !now.Before(t) {
			delete(a.jtis, k)
		}
	}
	if _, ok := a.jtis[jti]; ok {
		return jtiSeen
	}
	if len(a.jtis) >= maxSeenJTIs {
		return jtiFull
	}
	a.jtis[jti] = until
	return jtiNew
}

func (a *Auth) releaseJTI(jti string) {
	a.jtiMu.Lock()
	delete(a.jtis, jti)
	a.jtiMu.Unlock()
}

// errNoSessionEnder is returned by EndSessionsFor when the store cannot.
var errNoSessionEnder = errors.New("webauth: the session store does not implement SessionEnder")

// EndSessionsFor ends this app's sessions from one issuer sign-in (sid), or
// all of subject's sessions when sid is empty, and calls
// Hooks.SessionEnded for each. It is what a verified back-channel logout
// does, for apps that learn of a sign-out another way.
func (a *Auth) EndSessionsFor(ctx context.Context, subject, sid string) (int, error) {
	ender, ok := a.sessions.(SessionEnder)
	if !ok {
		return 0, errNoSessionEnder
	}
	if subject == "" && sid == "" {
		return 0, errors.New("webauth: subject or sid is required")
	}
	ended, err := ender.EndSessions(ctx, a.cfg.Issuer, subject, sid)
	if err != nil {
		return 0, err
	}
	for _, s := range ended {
		a.invalidateValid(s.ID)
		if a.hooks.SessionEnded != nil {
			a.hooks.SessionEnded(s)
		}
	}
	return len(ended), nil
}
