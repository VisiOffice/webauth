// Package fixture is a local stand-in for the suite's OpenID Connect
// issuer (VisiGrid), for development and tests only. It follows the
// profile webauth expects: discovery, RS256 keys with a kid, the code flow
// with S256 PKCE, nonce and state required, an exact redirect URI,
// client_secret_basic at the token endpoint, a 60-second code redeemed
// once, iss on the callback, and an ID token with a verified email.
//
// There is no password. The sign-in page lists the fixture's people;
// login_hint=<name> on the authorization request picks one without the
// page. Faults make it misbehave in one chosen way, for negative tests.
package fixture

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// User is one fixture account.
type User struct {
	Subject       string
	Email         string
	Name          string
	EmailVerified bool
	// Password enables headless sign-in (/api/apps/auth/login) for this user.
	Password string
	// MFACode is a fixed two-step code; when non-empty, headless login
	// responds with 202 and requires this code on /api/apps/auth/mfa.
	MFACode string
}

// DefaultUsers returns a starter set of fixture accounts for tests and
// development: verified users with passwords, a two-step user with a fixed
// code, and a user whose email is unverified.
func DefaultUsers() map[string]User {
	return map[string]User{
		"alice": {Subject: "sub-alice-7f3a", Email: "alice@example.test", Name: "Alice Example", EmailVerified: true, Password: "alice-password"},
		"bob":   {Subject: "sub-bob-2c91", Email: "bob@example.test", Name: "Bob Example", EmailVerified: true, Password: "bob-password"},
		"mfa":   {Subject: "sub-mfa-9a4e", Email: "mfa@example.test", Name: "MFA Example", EmailVerified: true, Password: "mfa-password", MFACode: "123456"},
		"carol": {Subject: "sub-carol-5d04", Email: "carol@example.test", Name: "Carol Unverified", EmailVerified: false, Password: "carol-password"},
	}
}

// Fault is one way the issuer can misbehave.
type Fault string

const (
	None             Fault = ""
	WrongCallbackIss Fault = "wrong-callback-iss" // iss on the callback is another issuer
	NoCallbackIss    Fault = "no-callback-iss"    // the callback has no iss
	ErrorCallback    Fault = "error-callback"     // error=access_denied instead of a code
	WrongNonce       Fault = "wrong-nonce"
	WrongAudience    Fault = "wrong-audience"
	WrongTokenIss    Fault = "wrong-token-iss"
	Expired          Fault = "expired"
	FutureIat        Fault = "future-iat"
	NoIat            Fault = "no-iat"
	Unverified       Fault = "unverified-email"
	VerifiedAsString Fault = "verified-as-string" // "email_verified":"true"
	NoEmail          Fault = "no-email"
	NoSubject        Fault = "no-subject"
	// NoSID leaves sid out of the ID token and the hand-off answer, as an
	// issuer without back-channel logout does.
	NoSID           Fault = "no-sid"
	BadSignature    Fault = "bad-signature" // signed by a key that is not published
	UnknownKid      Fault = "unknown-kid"
	NoIDToken       Fault = "no-id-token"
	CaptchaRequired Fault = "captcha-required" // 422 captcha_required on headless routes
	RateLimited     Fault = "rate-limited"     // 429 too_many_attempts on headless routes
	ServerError     Fault = "server-error"     // 500 server_error on headless and verify routes
	SignupsClosed   Fault = "signups-closed"   // 404 on /api/apps/auth/register
)

// Client is the one registered client.
type Client struct {
	ID          string
	Secret      string
	RedirectURI string
}

type request struct {
	client, redirect, state, nonce, challenge string
	user                                      string
	signup                                    bool
}

type code struct {
	request
	sid     string
	expires time.Time
}

type mfaChallenge struct {
	user    User
	expires time.Time
}

// AppCall records one request received on /api/apps/auth/* or
// /api/auth/verify/{token}. Secrets, passwords and tokens are not recorded.
type AppCall struct {
	Method    string
	Route     string
	ClientID  string
	HasBasic  bool
	BasicOK   bool
	Turnstile string
}

// Issuer is the fixture. Serve it at Issuer.URL.
type Issuer struct {
	URL    string
	client Client
	users  map[string]User
	key    *rsa.PrivateKey
	kid    string
	other  *rsa.PrivateKey // for BadSignature

	mu           sync.Mutex
	fault        Fault
	requests     map[string]request
	codes        map[string]code
	challenges   map[string]mfaChallenge
	resetTokens  map[string]bool
	verifyTokens map[string]bool
	appCalls     []AppCall
	exchanges    int
	Now          func() time.Time

	// The suite session (Grid's docs/suite-sign-in.md): browsers signed in
	// on the issuer, by the value of their fixture_suite cookie, and pending
	// hand-off tickets.
	suite    map[string]string
	handoffs map[string]handoff
	// sids are the issuer sign-in session ids (the ID token's sid) of
	// suite browsers, by fixture_suite cookie value; lastSID is the sid
	// of the most recent ID token.
	sids    map[string]string
	lastSID string
	// backchannelURI is the app's back-channel logout address, if set.
	backchannelURI string
	// BackchannelClient posts logout notices. Default http.DefaultClient
	// with a 5 second timeout and no redirects followed.
	BackchannelClient *http.Client
}

type handoff struct {
	user, challenge, returnTo string
	sid                       string // the issuer session the ticket will make, as Grid #165 answers
	expires                   time.Time
}

// Cookie names the fixture sets on the browser for the suite session.
const (
	SuiteCookie   = "fixture_suite"
	HandoffCookie = "fixture_handoff"
)

// New makes an issuer that will be served at url, with one client and
// these users by name. If users is nil, DefaultUsers() is used.
func New(url string, client Client, users map[string]User) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	copied := make(map[string]User)
	if users == nil {
		copied = DefaultUsers()
	} else {
		for k, v := range users {
			copied[k] = v
		}
	}
	return &Issuer{
		URL: strings.TrimRight(url, "/"), client: client, users: copied, key: key, kid: "fixture-1", other: other,
		requests: map[string]request{}, codes: map[string]code{},
		challenges: map[string]mfaChallenge{}, resetTokens: map[string]bool{}, verifyTokens: map[string]bool{},
		suite: map[string]string{}, handoffs: map[string]handoff{}, sids: map[string]string{},
		Now: time.Now,
	}, nil
}

// AddUser adds or replaces a fixture user by name.
func (i *Issuer) AddUser(name string, u User) {
	i.mu.Lock()
	i.users[name] = u
	i.mu.Unlock()
}

// AddResetToken registers a one-time password reset token accepted by
// /api/apps/auth/reset.
func (i *Issuer) AddResetToken(token string) {
	i.mu.Lock()
	i.resetTokens[token] = true
	i.mu.Unlock()
}

// AddVerifyToken registers a one-time email verification token accepted by
// /api/auth/verify/{token}.
func (i *Issuer) AddVerifyToken(token string) {
	i.mu.Lock()
	i.verifyTokens[token] = true
	i.mu.Unlock()
}

// AppCalls returns a copy of the recorded trusted-app and verify requests.
func (i *Issuer) AppCalls() []AppCall {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]AppCall, len(i.appCalls))
	copy(out, i.appCalls)
	return out
}

// ResetAppCalls clears the recorded trusted-app and verify requests.
func (i *Issuer) ResetAppCalls() {
	i.mu.Lock()
	i.appCalls = nil
	i.mu.Unlock()
}

// SetFault makes every later sign-in misbehave this way.
func (i *Issuer) SetFault(f Fault) {
	i.mu.Lock()
	i.fault = f
	i.mu.Unlock()
}

// SetRedirectURI changes the registered callback, for a client whose
// origin is only known once it listens.
func (i *Issuer) SetRedirectURI(uri string) {
	i.mu.Lock()
	i.client.RedirectURI = uri
	i.mu.Unlock()
}

// Exchanges is how many token requests succeeded.
func (i *Issuer) Exchanges() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.exchanges
}

// randomUUID is a random version-4 UUID, the form Grid's sids take.
func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func random() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (i *Issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, 200, map[string]any{
			"issuer":                                         i.URL,
			"authorization_endpoint":                         i.URL + "/oidc/authorize",
			"token_endpoint":                                 i.URL + "/oidc/token",
			"jwks_uri":                                       i.URL + "/oidc/jwks",
			"userinfo_endpoint":                              i.URL + "/oidc/userinfo",
			"response_types_supported":                       []string{"code"},
			"subject_types_supported":                        []string{"public"},
			"id_token_signing_alg_values_supported":          []string{"RS256"},
			"scopes_supported":                               []string{"openid", "email", "profile"},
			"token_endpoint_auth_methods_supported":          []string{"client_secret_basic"},
			"code_challenge_methods_supported":               []string{"S256"},
			"claims_supported":                               []string{"iss", "sub", "aud", "exp", "iat", "nonce", "email", "email_verified", "name"},
			"authorization_response_iss_parameter_supported": true,
		})
	case "/oidc/jwks":
		writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: i.kid, Algorithm: "RS256", Use: "sig"}}})
	case "/oidc/authorize":
		i.authorize(w, r)
	case "/oidc/approve":
		i.approve(w, r)
	case "/oidc/token":
		i.token(w, r)
	case "/oidc/handoff":
		i.handoffStart(w, r)
	case "/oidc/handoff/finish":
		i.handoffFinish(w, r)
	case "/oidc/signout":
		i.signOut(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/apps/auth/") {
			i.appAuth(w, r, strings.TrimPrefix(r.URL.Path, "/api/apps/auth/"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/auth/verify/") {
			i.verify(w, r, strings.TrimPrefix(r.URL.Path, "/api/auth/verify/"))
			return
		}
		http.NotFound(w, r)
	}
}

func (i *Issuer) appAuth(w http.ResponseWriter, r *http.Request, route string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, secret, basic := r.BasicAuth()
	var body map[string]string
	decodeErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body)

	i.mu.Lock()
	client := i.client
	basicOK := basic && id == client.ID && subtle.ConstantTimeCompare([]byte(secret), []byte(client.Secret)) == 1
	i.appCalls = append(i.appCalls, AppCall{
		Method:    r.Method,
		Route:     route,
		ClientID:  id,
		HasBasic:  basic,
		BasicOK:   basicOK,
		Turnstile: r.Header.Get("X-Turnstile-Token"),
	})
	fault := i.fault
	now := i.Now()
	if !basicOK {
		i.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if route == "register" && fault == SignupsClosed {
		i.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if fault == ServerError {
		i.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if fault == RateLimited {
		i.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_attempts"})
		return
	}
	if fault == CaptchaRequired && (route == "login" || route == "register" || route == "resend" || route == "forgot") {
		i.mu.Unlock()
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "captcha_required"})
		return
	}
	if decodeErr != nil || body == nil {
		i.mu.Unlock()
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Bad Request"})
		return
	}

	switch route {
	case "login":
		names := make([]string, 0, len(i.users))
		for name := range i.users {
			names = append(names, name)
		}
		sort.Strings(names)
		var matched *User
		for _, name := range names {
			u := i.users[name]
			if u.Password != "" && strings.EqualFold(u.Email, body["email"]) &&
				subtle.ConstantTimeCompare([]byte(body["password"]), []byte(u.Password)) == 1 {
				cp := u
				matched = &cp
				break
			}
		}
		if matched == nil {
			i.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !matched.EmailVerified {
			i.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "email_unverified"})
			return
		}
		if matched.MFACode != "" {
			ch := "fixture." + random()
			i.challenges[ch] = mfaChallenge{user: *matched, expires: now.Add(300 * time.Second)}
			i.mu.Unlock()
			writeJSON(w, http.StatusAccepted, map[string]any{
				"mfa_required": true,
				"challenge_id": ch,
				"expires_in":   300,
			})
			return
		}
		i.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{
			"sub":   matched.Subject,
			"email": matched.Email,
			"name":  matched.Name,
		})
	case "mfa":
		chID := body["challenge_id"]
		ch, ok := i.challenges[chID]
		if !ok || !now.Before(ch.expires) || subtle.ConstantTimeCompare([]byte(body["code"]), []byte(ch.user.MFACode)) != 1 {
			i.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		delete(i.challenges, chID)
		i.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{
			"sub":   ch.user.Subject,
			"email": ch.user.Email,
			"name":  ch.user.Name,
		})
	case "register":
		i.mu.Unlock()
		errs := map[string]any{}
		if len(strings.TrimSpace(body["name"])) < 2 {
			errs["name"] = []map[string]string{{"code": "length"}}
		}
		email := body["email"]
		at := strings.IndexByte(email, '@')
		if at <= 0 || at == len(email)-1 || strings.Contains(email, " ") {
			errs["email"] = []map[string]string{{"code": "email"}}
		}
		if len(errs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request", "errors": errs})
			return
		}
		writeJSON(w, http.StatusOK, nil)
	case "resend", "forgot":
		i.mu.Unlock()
		writeJSON(w, http.StatusOK, nil)
	case "handoff":
		var user string
		for name, u := range i.users {
			if u.Subject != "" && u.Subject == body["sub"] {
				user = name
			}
		}
		if user == "" || len(body["challenge"]) != 43 || !sameOrigin(body["return_to"], client.RedirectURI) {
			i.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		ticket := random()
		sid := randomUUID()
		i.handoffs[ticket] = handoff{user: user, challenge: body["challenge"], returnTo: body["return_to"], sid: sid, expires: now.Add(60 * time.Second)}
		noSID := i.fault == NoSID
		i.mu.Unlock()
		reply := map[string]any{"url": i.URL + "/oidc/handoff/finish?ticket=" + url.QueryEscape(ticket), "expires_in": 60, "sid": sid}
		if noSID { // an issuer from before the hand-off carried a sid
			delete(reply, "sid")
		}
		writeJSON(w, http.StatusOK, reply)
	case "reset":
		tok := body["token"]
		if !i.resetTokens[tok] {
			i.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		delete(i.resetTokens, tok)
		i.mu.Unlock()
		writeJSON(w, http.StatusOK, nil)
	default:
		i.mu.Unlock()
		http.NotFound(w, r)
	}
}

func (i *Issuer) verify(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	i.mu.Lock()
	i.appCalls = append(i.appCalls, AppCall{
		Method: r.Method,
		Route:  "verify",
	})
	fault := i.fault
	if fault == ServerError {
		i.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	ok := i.verifyTokens[token]
	if ok {
		delete(i.verifyTokens, token)
	}
	i.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, nil)
}

func (i *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	client := i.client
	i.mu.Unlock()
	if q.Get("client_id") != client.ID || q.Get("redirect_uri") != client.RedirectURI {
		http.Error(w, "unknown client or redirect URI", http.StatusBadRequest)
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	hasOpenID := false
	for _, s := range scopes {
		hasOpenID = hasOpenID || s == "openid"
	}
	if q.Get("response_type") != "code" || !hasOpenID || q.Get("state") == "" || q.Get("nonce") == "" ||
		q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "code flow with openid, state, nonce and S256 PKCE required", http.StatusBadRequest)
		return
	}
	req := request{
		client: client.ID, redirect: client.RedirectURI, state: q.Get("state"), nonce: q.Get("nonce"),
		challenge: q.Get("code_challenge"), signup: q.Get("screen_hint") == "signup",
	}
	id := random()
	i.mu.Lock()
	i.requests[id] = req
	names := make([]string, 0, len(i.users))
	snapshot := make(map[string]User, len(i.users))
	for name, u := range i.users {
		names = append(names, name)
		snapshot[name] = u
	}
	i.mu.Unlock()
	if q.Get("prompt") == "none" {
		if user := i.suiteUser(r); user != "" {
			i.finish(w, r, id, user)
			return
		}
		i.mu.Lock()
		delete(i.requests, id)
		i.mu.Unlock()
		back := url.Values{"state": {req.state}, "iss": {i.URL}, "error": {"login_required"}}
		http.Redirect(w, r, req.redirect+"?"+back.Encode(), http.StatusSeeOther)
		return
	}
	if hint := q.Get("login_hint"); hint != "" {
		i.finish(w, r, id, hint)
		return
	}
	sort.Strings(names)
	title := "Sign in"
	if req.signup {
		title = "Create an account"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>Fixture issuer</title><h1>Fixture issuer: %s</h1><p>Local stand-in for Grid. Choose who you are.</p><ul>", title)
	for _, name := range names {
		u := snapshot[name]
		fmt.Fprintf(w, `<li><a href="/oidc/approve?req=%s&amp;user=%s">%s &lt;%s&gt;%s</a></li>`,
			url.QueryEscape(id), url.QueryEscape(name), html.EscapeString(u.Name), html.EscapeString(u.Email), map[bool]string{true: "", false: " (email not verified)"}[u.EmailVerified])
	}
	fmt.Fprint(w, "</ul>")
}

func (i *Issuer) approve(w http.ResponseWriter, r *http.Request) {
	i.finish(w, r, r.URL.Query().Get("req"), r.URL.Query().Get("user"))
}

func (i *Issuer) finish(w http.ResponseWriter, r *http.Request, id, user string) {
	i.mu.Lock()
	req, ok := i.requests[id]
	delete(i.requests, id)
	fault := i.fault
	_, known := i.users[user]
	i.mu.Unlock()
	if !ok || !known {
		http.Error(w, "unknown request or user", http.StatusBadRequest)
		return
	}
	req.user = user
	back := url.Values{"state": {req.state}}
	switch fault {
	case WrongCallbackIss:
		back.Set("iss", i.URL+"/other")
	case NoCallbackIss:
	default:
		back.Set("iss", i.URL)
	}
	if fault == ErrorCallback {
		back.Set("error", "access_denied")
	} else {
		c := random()
		i.mu.Lock()
		sid := ""
		if v := cookie(r, SuiteCookie); v != "" {
			sid = i.sids[v]
		}
		if sid == "" {
			sid = "sid-" + random()
		}
		i.codes[c] = code{request: req, sid: sid, expires: i.Now().Add(60 * time.Second)}
		i.mu.Unlock()
		back.Set("code", c)
	}
	http.Redirect(w, r, req.redirect+"?"+back.Encode(), http.StatusSeeOther)
}

func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, secret, basic := r.BasicAuth()
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	i.mu.Lock()
	client := i.client
	i.mu.Unlock()
	// client_secret_basic only: credentials in the body are refused.
	if !basic || r.PostForm.Has("client_secret") || id != client.ID || subtle.ConstantTimeCompare([]byte(secret), []byte(client.Secret)) != 1 {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	c := r.PostForm.Get("code")
	i.mu.Lock()
	got, ok := i.codes[c]
	delete(i.codes, c) // redeemed once; a failed attempt spends it
	fault := i.fault
	now := i.Now()
	i.mu.Unlock()
	if r.PostForm.Get("grant_type") != "authorization_code" || !ok || !now.Before(got.expires) ||
		r.PostForm.Get("redirect_uri") != got.redirect {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != got.challenge {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	i.mu.Lock()
	user := i.users[got.user]
	i.mu.Unlock()
	claims := map[string]any{
		"iss": i.URL, "sub": user.Subject, "aud": client.ID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": got.nonce,
		"email": user.Email, "email_verified": user.EmailVerified,
	}
	if got.sid != "" && fault != NoSID {
		claims["sid"] = got.sid
	}
	if user.Name != "" {
		claims["name"] = user.Name
	}
	switch fault {
	case WrongNonce:
		claims["nonce"] = "not-" + got.nonce
	case WrongAudience:
		claims["aud"] = "another-client"
	case WrongTokenIss:
		claims["iss"] = i.URL + "/other"
	case Expired:
		claims["iat"] = now.Add(-10 * time.Minute).Unix()
		claims["exp"] = now.Add(-5 * time.Minute).Unix()
	case FutureIat:
		claims["iat"] = now.Add(10 * time.Minute).Unix()
		claims["exp"] = now.Add(15 * time.Minute).Unix()
	case NoIat:
		delete(claims, "iat")
	case Unverified:
		claims["email_verified"] = false
	case VerifiedAsString:
		claims["email_verified"] = "true"
	case NoEmail:
		delete(claims, "email")
	case NoSubject:
		delete(claims, "sub")
	}
	key, kid := i.key, i.kid
	switch fault {
	case BadSignature:
		key = i.other
	case UnknownKid:
		key, kid = i.other, "fixture-unknown"
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	out := map[string]any{"access_token": random(), "token_type": "Bearer", "expires_in": 300}
	if fault != NoIDToken {
		out["id_token"] = idToken
	}
	i.mu.Lock()
	i.exchanges++
	if s, ok := claims["sid"].(string); ok {
		i.lastSID = s
	}
	i.mu.Unlock()
	writeJSON(w, 200, out)
}

func sameOrigin(raw, registered string) bool {
	u, err := url.Parse(raw)
	reg, err2 := url.Parse(registered)
	return err == nil && err2 == nil && u.IsAbs() && u.User == nil && u.Fragment == "" &&
		u.Scheme == reg.Scheme && u.Host == reg.Host
}

func cookie(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func (i *Issuer) suiteUser(r *http.Request) string {
	v := cookie(r, SuiteCookie)
	if v == "" {
		return ""
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.suite[v]
}

// SuiteUser is who the browser holding this fixture_suite cookie value is
// signed in as on the issuer, or "".
func (i *Issuer) SuiteUser(cookieValue string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.suite[cookieValue]
}

// SignInSuite signs a browser in on the issuer as user and returns the
// fixture_suite cookie value to give it.
func (i *Issuer) SignInSuite(user string) string {
	return i.signInSuite(user, "sid-"+random())
}

func (i *Issuer) signInSuite(user, sid string) string {
	v := random()
	i.mu.Lock()
	i.suite[v] = user
	i.sids[v] = sid
	i.mu.Unlock()
	return v
}

// SuiteSID is the sid the issuer puts in ID tokens for the browser holding
// this fixture_suite cookie value, or "".
func (i *Issuer) SuiteSID(cookieValue string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.sids[cookieValue]
}

// LastSID is the sid of the most recent ID token the issuer returned.
func (i *Issuer) LastSID() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.lastSID
}

// LogoutToken is a back-channel logout token for the fixture's client, as
// Grid sends it: typ logout+jwt, RS256 with the issuer's key, iss, aud, iat,
// exp two minutes on, a fresh jti and the logout event. sub and sid are
// included when non-empty. edit, when not nil, may change the claims and
// headers before signing (for refusal tests); set Headers["typ"] to change
// the type and UseOtherKey to sign with a key the issuer does not publish.
func (i *Issuer) LogoutToken(sub, sid string, edit func(t *LogoutTokenParts)) string {
	now := i.Now()
	i.mu.Lock()
	client := i.client
	i.mu.Unlock()
	t := &LogoutTokenParts{
		Claims: map[string]any{
			"iss": i.URL, "aud": client.ID, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
			"jti":    random(),
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		},
		Headers: map[string]any{"typ": "logout+jwt"},
	}
	if sub != "" {
		t.Claims["sub"] = sub
	}
	if sid != "" {
		t.Claims["sid"] = sid
	}
	if edit != nil {
		edit(t)
	}
	key := i.key
	if t.UseOtherKey {
		key = i.other
	}
	opts := (&jose.SignerOptions{}).WithHeader("kid", i.kid)
	for k, v := range t.Headers {
		opts = opts.WithHeader(jose.HeaderKey(k), v)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		panic(err)
	}
	raw, err := jwt.Signed(signer).Claims(t.Claims).Serialize()
	if err != nil {
		panic(err)
	}
	return raw
}

// LogoutTokenParts is a logout token before signing; see LogoutToken.
type LogoutTokenParts struct {
	Claims      map[string]any
	Headers     map[string]any
	UseOtherKey bool
}

func challengeOf(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// handoffStart is GET /oidc/handoff: mark the browser, send it back with the
// mark's challenge.
func (i *Issuer) handoffStart(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	client := i.client
	i.mu.Unlock()
	if q.Get("client_id") != client.ID || !sameOrigin(q.Get("return_to"), client.RedirectURI) {
		http.Error(w, "unknown app or return address", http.StatusBadRequest)
		return
	}
	mark := random() + random()[:11]
	http.SetCookie(w, &http.Cookie{Name: HandoffCookie, Value: mark, Path: "/", MaxAge: 300, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	back, _ := url.Parse(q.Get("return_to"))
	bq := back.Query()
	bq.Set("handoff_challenge", challengeOf(mark))
	back.RawQuery = bq.Encode()
	http.Redirect(w, r, back.String(), http.StatusSeeOther)
}

// handoffFinish is GET /oidc/handoff/finish: spend the ticket and, in the
// browser that started the hand-off, sign it in on the issuer.
func (i *Issuer) handoffFinish(w http.ResponseWriter, r *http.Request) {
	ticket := r.URL.Query().Get("ticket")
	i.mu.Lock()
	h, ok := i.handoffs[ticket]
	delete(i.handoffs, ticket)
	now := i.Now()
	i.mu.Unlock()
	if !ok || !now.Before(h.expires) {
		http.Error(w, "this link has expired or was already used", http.StatusUnauthorized)
		return
	}
	if mark := cookie(r, HandoffCookie); mark != "" && subtle.ConstantTimeCompare([]byte(challengeOf(mark)), []byte(h.challenge)) == 1 {
		v := i.signInSuite(h.user, h.sid)
		http.SetCookie(w, &http.Cookie{Name: SuiteCookie, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.SetCookie(w, &http.Cookie{Name: HandoffCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, h.returnTo, http.StatusSeeOther)
}

// signOut is the issuer's sign-out page, done on the server here.
func (i *Issuer) signOut(w http.ResponseWriter, r *http.Request) {
	if v := cookie(r, SuiteCookie); v != "" {
		i.mu.Lock()
		sid := i.sids[v]
		sub := i.users[i.suite[v]].Subject
		delete(i.suite, v)
		delete(i.sids, v)
		target := i.backchannelURI
		i.mu.Unlock()
		// Like Grid: tell the app its sessions from this sign-in ended.
		if target != "" && sid != "" {
			i.postLogout(target, i.LogoutToken(sub, sid, nil))
		}
	}
	http.SetCookie(w, &http.Cookie{Name: SuiteCookie, Value: "", Path: "/", MaxAge: -1})
	i.mu.Lock()
	client := i.client
	i.mu.Unlock()
	q := r.URL.Query()
	if q.Get("client_id") == client.ID && sameOrigin(q.Get("return_to"), client.RedirectURI) {
		http.Redirect(w, r, q.Get("return_to"), http.StatusSeeOther)
		return
	}
	fmt.Fprint(w, "You are signed out.")
}

// SetBackchannelLogoutURI registers the app's back-channel logout address.
// The fixture posts a logout token (sub and sid) there when a browser signs
// out at /oidc/signout. An empty uri clears it.
func (i *Issuer) SetBackchannelLogoutURI(uri string) {
	i.mu.Lock()
	i.backchannelURI = uri
	i.mu.Unlock()
}

// PostLogout posts logout_token to the registered back-channel address and
// returns the status, as Grid would. It returns 0 when no address is set or
// the post failed.
func (i *Issuer) PostLogout(token string) int {
	i.mu.Lock()
	target := i.backchannelURI
	i.mu.Unlock()
	if target == "" {
		return 0
	}
	return i.postLogout(target, token)
}

func (i *Issuer) postLogout(target, token string) int {
	c := i.BackchannelClient
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := c.PostForm(target, url.Values{"logout_token": {token}})
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
