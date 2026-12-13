package webauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// BackchannelLogoutPath is where the issuer posts logout tokens. Register
// PublicOrigin + BackchannelLogoutPath with the issuer as the client's
// back-channel logout address.
const BackchannelLogoutPath = "/auth/backchannel-logout"

// BackchannelLogoutEvent is the events member every logout token carries.
const BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// maxSeenJTI bounds the replay memory. Only the issuer can sign a token
// that gets this far, so reaching it means something is wrong; the oldest
// entries are not dropped, new tokens are refused instead.
const maxSeenJTI = 10000

// HandleBackchannelLogout is POST /auth/backchannel-logout: the issuer
// telling the app that a sign-in ended (OpenID Connect Back-Channel Logout
// 1.0). It needs no cookie and no CSRF token: the logout token in the form
// field logout_token is the credential. It checks the token (RS256 with the
// issuer's published keys, typ logout+jwt, iss, aud, iat and exp, the
// back-channel logout event, no nonce, a sub or a sid, and a jti not seen
// before), then calls Hooks.BackchannelLogout. It answers 200 once the
// sessions are ended, 400 for a token that fails the checks, and 500 if
// the hook fails, so the issuer tries again.
//
// The seen-jti memory is this process's. Ending sessions is idempotent, so
// a token replayed to another server, or after a restart, ends nothing
// that was not already ended.
func (a *Auth) HandleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	NoStore(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.hooks.BackchannelLogout == nil || a.logoutVerifier == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		a.refuseLogout(w, "the request is not a form")
		return
	}
	raw := r.PostForm.Get("logout_token")
	if raw == "" {
		a.refuseLogout(w, "no logout_token")
		return
	}
	lt, err := a.verifyLogoutToken(r, raw)
	if err != nil {
		a.refuseLogout(w, err.Error())
		return
	}
	now := a.cfg.Now()
	a.mu.Lock()
	_, seen := a.seenJTI[lt.jti]
	full := len(a.seenJTI) >= maxSeenJTI
	a.mu.Unlock()
	if seen {
		a.refuseLogout(w, "the logout token was already used")
		return
	}
	if full {
		a.cfg.Logf("webauth: back-channel logout: too many recent logout tokens")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if err := a.hooks.BackchannelLogout(r.Context(), lt.sub, lt.sid); err != nil {
		a.cfg.Logf("webauth: back-channel logout: ending sessions failed: %v", err)
		http.Error(w, "could not end sessions", http.StatusInternalServerError)
		return
	}
	a.mu.Lock()
	// Remembered only once acted on, so a retry after a failure is not
	// taken for a replay. Kept a minute past exp, for clock skew.
	a.seenJTI[lt.jti] = lt.exp.Add(time.Minute)
	if a.seenJTI[lt.jti].Before(now) {
		delete(a.seenJTI, lt.jti)
	}
	// Ended sessions must not be honoured from the cache.
	a.validCache = make(map[string]validEntry)
	a.validGen++
	a.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (a *Auth) refuseLogout(w http.ResponseWriter, why string) {
	a.cfg.Logf("webauth: back-channel logout refused: %s", why)
	WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
}

type logoutToken struct {
	sub, sid, jti string
	exp           time.Time
}

func (a *Auth) verifyLogoutToken(r *http.Request, raw string) (logoutToken, error) {
	var lt logoutToken
	// The header first: a logout token is explicitly typed, so an ID token
	// (typ JWT) from the same issuer is never taken for one.
	head, _, ok := strings.Cut(raw, ".")
	if !ok {
		return lt, errors.New("the logout token is not a JWT")
	}
	hb, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return lt, errors.New("the logout token's header is unreadable")
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(hb, &header) != nil {
		return lt, errors.New("the logout token's header is unreadable")
	}
	if typ := strings.ToLower(header.Typ); typ != "logout+jwt" && typ != "application/logout+jwt" {
		return lt, fmt.Errorf("the token's typ is %q, not logout+jwt", sanitize(header.Typ))
	}
	// Signature against the issuer's published keys (RS256 only), iss
	// exactly the issuer, aud containing the client id, exp in the future.
	tok, err := a.logoutVerifier.Verify(r.Context(), raw)
	if err != nil {
		return lt, fmt.Errorf("the logout token did not verify: %s", sanitize(err.Error()))
	}
	var claims struct {
		Subject string                     `json:"sub"`
		SID     string                     `json:"sid"`
		JTI     string                     `json:"jti"`
		Events  map[string]json.RawMessage `json:"events"`
		Nonce   *json.RawMessage           `json:"nonce"`
	}
	if err := tok.Claims(&claims); err != nil {
		return lt, errors.New("the logout token's claims are unreadable")
	}
	now := a.cfg.Now()
	if tok.IssuedAt.IsZero() || tok.IssuedAt.After(now.Add(time.Minute)) {
		return lt, errors.New("the logout token's iat is missing or in the future")
	}
	if ev, ok := claims.Events[BackchannelLogoutEvent]; !ok || !jsonObject(ev) {
		return lt, errors.New("the token has no back-channel logout event")
	}
	if claims.Nonce != nil {
		return lt, errors.New("the logout token has a nonce")
	}
	if claims.Subject == "" && claims.SID == "" {
		return lt, errors.New("the logout token has neither sub nor sid")
	}
	if claims.JTI == "" || len(claims.JTI) > 256 {
		return lt, errors.New("the logout token's jti is missing or too long")
	}
	return logoutToken{sub: claims.Subject, sid: claims.SID, jti: claims.JTI, exp: tok.Expiry}, nil
}

func jsonObject(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal(raw, &m) == nil && m != nil
}
