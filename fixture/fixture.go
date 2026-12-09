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
	BadSignature     Fault = "bad-signature" // signed by a key that is not published
	UnknownKid       Fault = "unknown-kid"
	NoIDToken        Fault = "no-id-token"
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
	expires time.Time
}

// Issuer is the fixture. Serve it at Issuer.URL.
type Issuer struct {
	URL    string
	client Client
	users  map[string]User
	key    *rsa.PrivateKey
	kid    string
	other  *rsa.PrivateKey // for BadSignature

	mu        sync.Mutex
	fault     Fault
	requests  map[string]request
	codes     map[string]code
	exchanges int
	Now       func() time.Time
}

// New makes an issuer that will be served at url, with one client and
// these users by name.
func New(url string, client Client, users map[string]User) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Issuer{
		URL: strings.TrimRight(url, "/"), client: client, users: users, key: key, kid: "fixture-1", other: other,
		requests: map[string]request{}, codes: map[string]code{}, Now: time.Now,
	}, nil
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
	default:
		http.NotFound(w, r)
	}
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
	i.mu.Unlock()
	if hint := q.Get("login_hint"); hint != "" {
		i.finish(w, r, id, hint)
		return
	}
	names := make([]string, 0, len(i.users))
	for name := range i.users {
		names = append(names, name)
	}
	sort.Strings(names)
	title := "Sign in"
	if req.signup {
		title = "Create an account"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>Fixture issuer</title><h1>Fixture issuer: %s</h1><p>Local stand-in for Grid. Choose who you are.</p><ul>", title)
	for _, name := range names {
		u := i.users[name]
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
	i.mu.Unlock()
	if _, known := i.users[user]; !ok || !known {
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
		i.codes[c] = code{request: req, expires: i.Now().Add(60 * time.Second)}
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
	user := i.users[got.user]
	claims := map[string]any{
		"iss": i.URL, "sub": user.Subject, "aud": client.ID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": got.nonce,
		"email": user.Email, "email_verified": user.EmailVerified,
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
	i.mu.Unlock()
	writeJSON(w, 200, out)
}
