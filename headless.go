package webauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// Additional routes served in headless sign-in mode.
const (
	MFAPath        = "/auth/mfa"
	ResendPath     = "/auth/resend"
	ForgotPath     = "/auth/forgot"
	ResetPath      = "/auth/reset"
	VerifyPath     = "/auth/verify"
	StylesheetPath = "/auth/account.css"
	// HandoffPath is where the issuer returns the browser during the suite
	// sign-in hand-off (HeadlessConfig.SuiteSignIn).
	HandoffPath = "/auth/handoff"
)

const (
	minPassword       = 8
	maxAuthBodyBytes  = 16 << 10
	maxGridReplyBytes = 64 << 10
	gridTimeout       = 15 * time.Second
	mfaCookieTTL      = 300
	// The hand-off must come back within this long after a sign-in.
	handoffCookieTTL = 300
	maxChallengeLen  = 512
)

// HeadlessConfig configures the package's own sign-in, signup, two-step and
// password pages backed by Grid's trusted-app account API (/api/apps/auth/*).
type HeadlessConfig struct {
	// Product is the app's name on every page and message: "VisiWrite".
	Product string
	// AccountAPI is where Grid's account API lives. Default cfg.Issuer.
	AccountAPI string
	// TurnstileSiteKey is the public key of the suite's Turnstile widget.
	// Empty turns the widget off (development, tests).
	TurnstileSiteKey string
	// Stylesheet is an app-relative URL of the account pages' stylesheet.
	// Empty serves the package's own at /auth/account.css.
	Stylesheet string
	// SignupMessage is the line under "Create your account". Optional.
	SignupMessage string
	// SuiteSignIn shares one sign-in across the suite through the issuer
	// (Grid's docs/suite-sign-in.md). With it on:
	//   - GET /auth/login first asks the issuer, with prompt=none, whether
	//     the browser is signed in there; if so the person is signed in here
	//     with no form. It needs /auth/callback registered with the issuer
	//     (Auth.Callback) and makes NewHeadless fetch the issuer's discovery.
	//   - A sign-in on these pages is passed on to the issuer (GET
	//     /auth/handoff), so the person's other apps find them signed in.
	//   - POST /api/auth/logout answers 200 {"signOut": url}: the page should
	//     send the browser there to end the suite session as well.
	SuiteSignIn bool
}

//go:embed account.css
var accountCSS []byte

var accountCSSVersion = func() string {
	sum := sha256.Sum256(accountCSS)
	return hex.EncodeToString(sum[:6])
}()

var accountPage = template.Must(template.New("account").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="referrer" content="same-origin">
  <title>{{.Title}} · {{.Product}}</title>
  <meta name="application-name" content="{{.Product}}">
  <meta name="description" content="Sign in to {{.Product}} or manage access to your account.">
  <meta name="robots" content="noindex">
  <link rel="stylesheet" href="{{.Stylesheet}}">
  {{if .Turnstile}}<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>{{end}}
</head>
<body><header><a class="brand" href="/">{{.Product}}</a></header><main><h1>{{.Title}}</h1>{{if .Message}}<p>{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}` +
	`{{with .Form}}<form class="account" method="post" action="{{.Action}}"><input type="hidden" name="return" value="{{$.Return}}">{{range .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}` +
	`{{range .Fields}}<label>{{.Label}}<input name="{{.Name}}" type="{{.Type}}" autocomplete="{{.Auto}}"{{if .Value}} value="{{.Value}}"{{end}}{{if .Mode}} inputmode="{{.Mode}}"{{end}} required></label>{{end}}` +
	`{{if $.Turnstile}}<div class="cf-turnstile" data-sitekey="{{$.SiteKey}}"></div>{{end}}<button class="cta" type="submit">{{.Submit}}</button></form>` +
	`{{range .Links}}<p class="note"><a href="{{.Href}}">{{.Text}}</a></p>{{end}}{{end}}</main></body></html>`))

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// NewHeadless builds an Auth that serves its own sign-in, signup, two-step and
// password pages and verifies credentials with Grid's trusted-app account API.
// No OIDC discovery request is made unless h.SuiteSignIn is set.
func NewHeadless(ctx context.Context, cfg Config, h HeadlessConfig, hooks Hooks) (*Auth, error) {
	cfg, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	h.Product = strings.TrimSpace(h.Product)
	if h.Product == "" {
		return nil, errors.New("webauth: headless product name is required")
	}
	h.AccountAPI = strings.TrimRight(strings.TrimSpace(h.AccountAPI), "/")
	if h.AccountAPI == "" {
		h.AccountAPI = strings.TrimRight(cfg.Issuer, "/")
	}
	apiURL, err := url.Parse(h.AccountAPI)
	if err != nil || apiURL.Host == "" || apiURL.RawQuery != "" || apiURL.Fragment != "" || apiURL.User != nil {
		return nil, fmt.Errorf("webauth: account API %q is not a valid URL", h.AccountAPI)
	}
	if cfg.Production {
		if apiURL.Scheme != "https" {
			return nil, errors.New("webauth: production needs an https account API")
		}
	} else if apiURL.Scheme != "http" && apiURL.Scheme != "https" {
		return nil, fmt.Errorf("webauth: account API %q must use http or https", h.AccountAPI)
	}
	h.Stylesheet = strings.TrimSpace(h.Stylesheet)
	if h.Stylesheet != "" && SafeReturn(h.Stylesheet) != h.Stylesheet {
		return nil, fmt.Errorf("webauth: stylesheet %q is not an app-relative path", h.Stylesheet)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 20 * time.Second, CheckRedirect: noRedirect}
	} else {
		clientCopy := *cfg.HTTPClient
		if clientCopy.CheckRedirect == nil {
			clientCopy.CheckRedirect = noRedirect
		}
		cfg.HTTPClient = &clientCopy
	}
	a := newBaseAuth(cfg, hooks)
	a.headless = &h
	if h.SuiteSignIn {
		if err := a.discover(ctx); err != nil {
			a.Close()
			return nil, err
		}
	}
	return a, nil
}

// CheckAccountAPI probes Grid's trusted-app account API to verify that Grid
// is reachable and accepts this app's client credentials (and lists the client
// in settings.trusted_apps). It is only supported on a headless Auth.
//
// It POSTs the JSON string "probe" to {AccountAPI}/api/apps/auth/mfa with
// HTTP Basic credentials. Grid authenticates the app first (no Turnstile on
// this route) and then rejects the body shape with 4xx, so:
//   - 401 returns an error explaining that Grid refused the credentials or
//     does not list the client in settings.trusted_apps.
//   - a network failure or 5xx returns an error saying Grid could not be
//     reached.
//   - any other status (such as 400, 415 or 422) returns nil.
func (a *Auth) CheckAccountAPI(ctx context.Context) error {
	if a.headless == nil {
		return errors.New("webauth: CheckAccountAPI is only supported in headless mode")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, gridTimeout)
	defer cancel()

	endpoint := a.headless.AccountAPI + "/api/apps/auth/mfa"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(`"probe"`))
	if err != nil {
		return fmt.Errorf("webauth: could not reach Grid account API (status 0): %w", err)
	}
	req.SetBasicAuth(a.cfg.ClientID, a.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/json")

	res, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("webauth: could not reach Grid account API (status 0): %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxGridReplyBytes))
	_ = res.Body.Close()

	switch {
	case res.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("webauth: Grid refused this app's client id (%q) or secret, or the client is not in Grid's settings.trusted_apps", a.cfg.ClientID)
	case res.StatusCode >= 500:
		return fmt.Errorf("webauth: could not reach Grid account API (status %d)", res.StatusCode)
	default:
		return nil
	}
}

func (a *Auth) mfaCookie() string { return a.cookie("_mfa") }

func (a *Auth) handoffCookie() string { return a.cookie("_handoff") }

func (a *Auth) issuerURL(path string, q url.Values) string {
	return strings.TrimRight(a.cfg.Issuer, "/") + path + "?" + q.Encode()
}

// suiteSignOut is the issuer page that ends the suite session and returns
// here.
func (a *Auth) suiteSignOut() string {
	return a.issuerURL("/oidc/signout", url.Values{"client_id": {a.cfg.ClientID}, "return_to": {a.cfg.PublicOrigin + "/"}})
}

func withReturn(path, ret string) string {
	if ret == "/" {
		return path
	}
	return path + "?" + url.Values{"return": {ret}}.Encode()
}

type field struct{ Label, Name, Type, Auto, Value, Mode string }
type hiddenField struct{ Name, Value string }
type formLink struct{ Href, Text string }

type accountForm struct {
	Action, Submit string
	Fields         []field
	Hidden         []hiddenField
	Human          bool
	Links          []formLink
}

type accountView struct {
	Product                string
	Stylesheet             string
	Title, Message, Return string
	Error                  string
	Form                   *accountForm
	Turnstile              bool
	SiteKey                string
}

func (a *Auth) loginForm(ret, email string) *accountForm {
	return &accountForm{
		Action: LoginPath,
		Submit: "Sign in",
		Human:  true,
		Fields: []field{
			{"Email", "email", "email", "username", email, ""},
			{"Password", "password", "password", "current-password", "", ""},
		},
		Links: []formLink{
			{withReturn(ForgotPath, ret), "Forgot your password?"},
			{withReturn(SignupPath, ret), "New to " + a.headless.Product + "? Create an account"},
		},
	}
}

func (a *Auth) signupForm(ret, name, email string) *accountForm {
	return &accountForm{
		Action: SignupPath,
		Submit: "Create account",
		Human:  true,
		Fields: []field{
			{"Name", "name", "text", "name", name, ""},
			{"Email", "email", "email", "email", email, ""},
			{"Password (8 characters or more)", "password", "password", "new-password", "", ""},
		},
		Links: []formLink{
			{withReturn(LoginPath, ret), "Already have an account? Sign in"},
		},
	}
}

func mfaForm() *accountForm {
	return &accountForm{
		Action: MFAPath,
		Submit: "Continue",
		Fields: []field{
			{"Code from your authenticator app, or a recovery code", "code", "text", "one-time-code", "", "numeric"},
		},
	}
}

func resendForm(email string) *accountForm {
	return &accountForm{
		Action: ResendPath,
		Submit: "Send the email again",
		Human:  true,
		Hidden: []hiddenField{{Name: "email", Value: email}},
	}
}

func forgotForm(ret, email string) *accountForm {
	return &accountForm{
		Action: ForgotPath,
		Submit: "Send reset link",
		Human:  true,
		Fields: []field{
			{"Email", "email", "email", "username", email, ""},
		},
		Links: []formLink{
			{withReturn(LoginPath, ret), "Back to sign in"},
		},
	}
}

func resetForm(token string) *accountForm {
	return &accountForm{
		Action: ResetPath,
		Submit: "Set password",
		Hidden: []hiddenField{{Name: "token", Value: token}},
		Fields: []field{
			{"New password (8 characters or more)", "password", "password", "new-password", "", ""},
		},
	}
}

// gridToken reports whether v has the shape of a Grid email verification or
// reset token (a UUID), so nothing else is ever forwarded to the issuer.
func gridToken(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range v {
		dash := i == 8 || i == 13 || i == 18 || i == 23
		if dash != (c == '-') || (!dash && !strings.ContainsRune("0123456789abcdefABCDEF", c)) {
			return false
		}
	}
	return true
}

func (a *Auth) accountScreen(w http.ResponseWriter, status int, v accountView) {
	v.Product = a.headless.Product
	if a.headless.Stylesheet != "" {
		v.Stylesheet = a.headless.Stylesheet
	} else {
		v.Stylesheet = StylesheetPath + "?v=" + accountCSSVersion
	}
	if v.Form != nil && v.Form.Human && a.headless.TurnstileSiteKey != "" {
		v.Turnstile = true
		v.SiteKey = a.headless.TurnstileSiteKey
	}
	if v.Turnstile {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	} else {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	}
	NoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// same-origin, not no-referrer: under no-referrer a browser submits forms
	// with "Origin: null", which SameOrigin rightly refuses. Other sites
	// (Cloudflare's frame included) still get no referrer.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	_ = accountPage.Execute(w, v)
}

type gridReply struct {
	Status int
	Code   string
	Body   []byte
}

// grid calls one trusted-app account endpoint on Grid. Network failures are
// status 0. Never logs passwords, tokens, codes or secrets: failures log only
// the route and HTTP status.
func (a *Auth) grid(ctx context.Context, route string, body any, turnstile string) gridReply {
	data, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, gridTimeout)
	defer cancel()
	endpoint := a.headless.AccountAPI + "/api/apps/auth/" + route
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		a.cfg.Logf("webauth: grid %s: status=0", route)
		return gridReply{}
	}
	req.SetBasicAuth(a.cfg.ClientID, a.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	if turnstile != "" {
		req.Header.Set("X-Turnstile-Token", turnstile)
	}
	res, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		a.cfg.Logf("webauth: grid %s: status=0", route)
		return gridReply{}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, maxGridReplyBytes))
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	if res.StatusCode >= 400 {
		a.cfg.Logf("webauth: grid %s: status=%d", route, res.StatusCode)
	}
	return gridReply{Status: res.StatusCode, Code: e.Error, Body: raw}
}

func (a *Auth) problem(g gridReply) (string, bool) {
	switch {
	case g.Status == 0 || g.Status >= 500:
		return a.headless.Product + " couldn't reach the sign-in service. Try again in a minute.", true
	case g.Status == http.StatusUnprocessableEntity && strings.HasPrefix(g.Code, "captcha"):
		return "Complete the check below, then try again.", true
	case g.Status == http.StatusTooManyRequests:
		return "Too many attempts. Try again in 15 minutes.", true
	}
	return "", false
}

func (g gridReply) validation() string {
	var v struct {
		Errors map[string]any `json:"errors"`
	}
	_ = json.Unmarshal(g.Body, &v)
	switch {
	case v.Errors["name"] != nil:
		return "Enter your name (at least 2 characters)."
	case v.Errors["email"] != nil:
		return "Enter a valid email address."
	}
	return "Check the details and try again."
}

func (a *Auth) headlessSignIn(w http.ResponseWriter, r *http.Request, raw []byte, ret string) bool {
	var id struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if json.Unmarshal(raw, &id) != nil || id.Sub == "" || id.Email == "" {
		return false
	}
	s, err := a.startSession(w, r, Identity{
		Issuer:  a.cfg.Issuer,
		Subject: id.Sub,
		Email:   id.Email,
		Name:    id.Name,
	}, "")
	if err != nil {
		return false
	}
	a.setCookie(w, a.mfaCookie(), "", -1)
	next := ret
	if a.hooks.AfterSignIn != nil {
		next = SafeReturn(a.hooks.AfterSignIn(s, "", ret))
	}
	if a.headless.SuiteSignIn {
		// Pass the sign-in on to the issuer, which comes back to
		// HandleHandoff with the browser's challenge.
		a.setCookie(w, a.handoffCookie(), "1", handoffCookieTTL)
		back := a.cfg.PublicOrigin + HandoffPath + "?" + url.Values{"next": {next}}.Encode()
		next = a.issuerURL("/oidc/handoff", url.Values{"client_id": {a.cfg.ClientID}, "return_to": {back}})
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
	return true
}

// HandleHandoff is GET /auth/handoff, the hand-off's middle step: the issuer
// has marked this browser and sends back its challenge; the server asks Grid
// for a ticket bound to it, for the person signed in here, and the browser
// takes it to the issuer, which returns it to next. It runs only right after
// a sign-in on these pages (the hand-off cookie). Whatever goes wrong, the
// browser continues to next: the person is signed in here either way.
func (a *Auth) HandleHandoff(w http.ResponseWriter, r *http.Request) {
	NoStore(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	next := SafeReturn(q.Get("next"))
	pending := cookieValue(r, a.handoffCookie()) != ""
	a.setCookie(w, a.handoffCookie(), "", -1)
	s, ok := a.Current(r)
	challenge := q.Get("handoff_challenge")
	if !pending || !ok || challenge == "" || len(challenge) > 64 {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	g := a.grid(r.Context(), "handoff", map[string]string{
		"sub":       s.Identity.Subject,
		"challenge": challenge,
		"return_to": a.cfg.PublicOrigin + next,
	}, "")
	var reply struct {
		URL string `json:"url"`
		// SID is the issuer session the browser will have once it spends
		// the ticket (Grid #165). Kept with this session, as an ID token's
		// sid is, so signing that browser out anywhere in the suite sends a
		// back-channel logout naming it.
		SID string `json:"sid"`
	}
	finish := strings.TrimRight(a.cfg.Issuer, "/") + "/oidc/handoff/finish?"
	if g.Status != http.StatusOK || json.Unmarshal(g.Body, &reply) != nil || !strings.HasPrefix(reply.URL, finish) {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if reply.SID != "" && s.SID == "" {
		if !gridToken(reply.SID) {
			a.cfg.Logf("webauth: hand-off: the issuer's sid is not a token; not kept")
		} else {
			s.SID = reply.SID
			if err := a.sessions.Put(r.Context(), s); err != nil {
				// Signed in here either way; only a sign-out elsewhere
				// in this browser won't reach this session.
				a.cfg.Logf("webauth: hand-off: saving the session's sid failed: %v", err)
			}
		}
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, reply.URL, http.StatusSeeOther)
}

func (a *Auth) handleIdentity(w http.ResponseWriter, r *http.Request, g gridReply, ret, email string, again func(string)) {
	switch {
	case g.Status == http.StatusOK:
		if !a.headlessSignIn(w, r, g.Body, ret) {
			again(a.headless.Product + " couldn't reach the sign-in service. Try again in a minute.")
		}
	case g.Status == http.StatusAccepted:
		var c struct {
			ChallengeID string `json:"challenge_id"`
		}
		_ = json.Unmarshal(g.Body, &c)
		if c.ChallengeID == "" || len(c.ChallengeID) > maxChallengeLen {
			again("That didn't go through. Try again.")
			return
		}
		a.setCookie(w, a.mfaCookie(), c.ChallengeID, mfaCookieTTL)
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Two-step sign-in",
			Message: "Enter the code from your authenticator app.",
			Return:  ret,
			Form:    mfaForm(),
		})
	case g.Status == http.StatusForbidden && g.Code == "email_unverified":
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Confirm your email",
			Message: "Open the link we sent to " + email + " to finish setting up your account, then sign in.",
			Return:  ret,
			Form:    resendForm(email),
		})
	default:
		if msg, ok := a.problem(g); ok {
			again(msg)
			return
		}
		again("")
	}
}

func (a *Auth) parseHeadlessPost(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if !a.SameOrigin(r) {
		http.Error(w, "Same-origin POST required", http.StatusForbidden)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Request too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		http.Error(w, "Bad form", http.StatusBadRequest)
		return nil, false
	}
	return r.PostForm, true
}

func (a *Auth) handleHeadlessLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ret := returnParam(r.URL.Query())
		if a.headless.SuiteSignIn && cookieValue(r, a.checkCookie()) == "" {
			// Ask the issuer first, once per window; see SuiteSignIn.
			a.beginLogin(w, r, ret, "", false, true)
			return
		}
		msg := ""
		if r.URL.Query().Get("confirmed") == "1" {
			msg = "Your email is confirmed. Sign in to continue."
		}
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Sign in",
			Message: msg,
			Return:  ret,
			Form:    a.loginForm(ret, ""),
		})
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		email := strings.TrimSpace(f.Get("email"))
		human := f.Get("cf-turnstile-response")
		again := func(msg string) {
			if msg == "" {
				msg = "That email and password don't match."
			}
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Sign in",
				Error:  msg,
				Return: ret,
				Form:   a.loginForm(ret, email),
			})
		}
		a.handleIdentity(w, r, a.grid(r.Context(), "login", map[string]string{
			"email":    email,
			"password": f.Get("password"),
		}, human), ret, email, again)
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleSignup serves /auth/signup. In redirect mode it starts a sign-up at
// the issuer; in headless mode it renders and submits the create-account form.
func (a *Auth) HandleSignup(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		NoStore(w)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		a.BeginLogin(w, r, returnParam(r.URL.Query()), "", true)
		return
	}
	switch r.Method {
	case http.MethodGet:
		ret := returnParam(r.URL.Query())
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Create your account",
			Message: a.headless.SignupMessage,
			Return:  ret,
			Form:    a.signupForm(ret, "", ""),
		})
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		name := strings.TrimSpace(f.Get("name"))
		email := strings.TrimSpace(f.Get("email"))
		human := f.Get("cf-turnstile-response")
		again := func(msg string) {
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Create your account",
				Error:  msg,
				Return: ret,
				Form:   a.signupForm(ret, name, email),
			})
		}
		if utf8.RuneCountInString(f.Get("password")) < minPassword {
			again("Use a password of 8 characters or more.")
			return
		}
		g := a.grid(r.Context(), "register", map[string]string{
			"name":     name,
			"email":    email,
			"password": f.Get("password"),
		}, human)
		if msg, ok := a.problem(g); ok {
			again(msg)
		} else if g.Status == http.StatusBadRequest {
			again(g.validation())
		} else if g.Status == http.StatusNotFound {
			again("New accounts aren't open yet.")
		} else if g.Status != http.StatusOK {
			again("That didn't go through. Try again.")
		} else {
			a.accountScreen(w, http.StatusOK, accountView{
				Title:   "Check your email",
				Message: "We sent a link to " + email + ". Open it to finish creating your account. It can take a minute to arrive.",
				Return:  ret,
				Form:    resendForm(email),
			})
		}
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleMFA serves /auth/mfa in headless mode.
func (a *Auth) HandleMFA(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		NoStore(w)
		http.Redirect(w, r, withReturn(LoginPath, returnParam(r.URL.Query())), http.StatusSeeOther)
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		challenge := cookieValue(r, a.mfaCookie())
		if challenge == "" {
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Sign in",
				Error:  "That took too long. Sign in again.",
				Return: ret,
				Form:   a.loginForm(ret, ""),
			})
			return
		}
		again := func(msg string) {
			if msg == "" {
				msg = "That code didn't work. Check it and try again."
			}
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Two-step sign-in",
				Error:  msg,
				Return: ret,
				Form:   mfaForm(),
			})
		}
		a.handleIdentity(w, r, a.grid(r.Context(), "mfa", map[string]string{
			"challenge_id": challenge,
			"code":         strings.TrimSpace(f.Get("code")),
		}, ""), ret, "", again)
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleResend serves /auth/resend in headless mode.
func (a *Auth) HandleResend(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		NoStore(w)
		http.Redirect(w, r, withReturn(LoginPath, returnParam(r.URL.Query())), http.StatusSeeOther)
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		email := strings.TrimSpace(f.Get("email"))
		human := f.Get("cf-turnstile-response")
		g := a.grid(r.Context(), "resend", map[string]string{"email": email}, human)
		v := accountView{
			Title:   "Check your email",
			Message: "If " + email + " still needs confirming, a new link is on its way.",
			Return:  ret,
			Form:    resendForm(email),
		}
		if msg, ok := a.problem(g); ok {
			v.Message, v.Error = "", msg
		}
		a.accountScreen(w, http.StatusOK, v)
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleForgot serves /auth/forgot in headless mode.
func (a *Auth) HandleForgot(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		ret := returnParam(r.URL.Query())
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Reset your password",
			Message: "We'll email you a link to choose a new one.",
			Return:  ret,
			Form:    forgotForm(ret, ""),
		})
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		email := strings.TrimSpace(f.Get("email"))
		human := f.Get("cf-turnstile-response")
		g := a.grid(r.Context(), "forgot", map[string]string{"email": email}, human)
		if msg, ok := a.problem(g); ok {
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Reset your password",
				Error:  msg,
				Return: ret,
				Form:   forgotForm(ret, email),
			})
			return
		}
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Check your email",
			Message: "If there's a " + a.headless.Product + " account for " + email + ", we sent it a link to reset the password. The link works for 30 minutes.",
			Return:  ret,
		})
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleReset serves /auth/reset in headless mode.
func (a *Auth) HandleReset(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		ret := returnParam(r.URL.Query())
		token := r.URL.Query().Get("token")
		if !gridToken(token) {
			a.accountScreen(w, http.StatusBadRequest, accountView{
				Title:   "That link doesn't work",
				Message: "Ask for a new reset link and use the newest email.",
				Return:  ret,
				Form:    forgotForm(ret, ""),
			})
			return
		}
		a.accountScreen(w, http.StatusOK, accountView{
			Title:   "Choose a new password",
			Message: "This signs you out everywhere else.",
			Return:  ret,
			Form:    resetForm(token),
		})
	case http.MethodPost:
		f, ok := a.parseHeadlessPost(w, r)
		if !ok {
			return
		}
		ret := returnParam(f)
		token := f.Get("token")
		if !gridToken(token) {
			a.accountScreen(w, http.StatusBadRequest, accountView{
				Title:   "That link doesn't work",
				Message: "Ask for a new reset link and use the newest email.",
				Return:  ret,
				Form:    forgotForm(ret, ""),
			})
			return
		}
		if utf8.RuneCountInString(f.Get("password")) < minPassword {
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Choose a new password",
				Error:  "Use a password of 8 characters or more.",
				Return: ret,
				Form:   resetForm(token),
			})
			return
		}
		g := a.grid(r.Context(), "reset", map[string]string{
			"token":    token,
			"password": f.Get("password"),
		}, "")
		switch msg, ok := a.problem(g); {
		case ok:
			a.accountScreen(w, http.StatusOK, accountView{
				Title:  "Choose a new password",
				Error:  msg,
				Return: ret,
				Form:   resetForm(token),
			})
		case g.Status == http.StatusOK:
			a.accountScreen(w, http.StatusOK, accountView{
				Title:   "Password changed",
				Message: "Sign in with your new password.",
				Return:  ret,
				Form:    a.loginForm(ret, ""),
			})
		default:
			a.accountScreen(w, http.StatusBadRequest, accountView{
				Title:   "That link has expired",
				Message: "Reset links work once, for 30 minutes. Ask for a new one.",
				Return:  ret,
				Form:    forgotForm(ret, ""),
			})
		}
	default:
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleVerify serves GET /auth/verify?token= in headless mode. It forwards
// UUID-shaped tokens to Grid's /api/auth/verify/{token}:
//   - 2xx redirects to /auth/login?confirmed=1.
//   - malformed tokens (without calling Grid) or Grid 4xx render a 400 page
//     with the sign-in form.
//   - 5xx or network failures render a 503 page.
func (a *Auth) HandleVerify(w http.ResponseWriter, r *http.Request) {
	if a.headless == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost && !a.SameOrigin(r) {
		http.Error(w, "Same-origin POST required", http.StatusForbidden)
		return
	}
	NoStore(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ret := returnParam(r.URL.Query())
	badLink := func() {
		a.accountScreen(w, http.StatusBadRequest, accountView{
			Title:   "That link doesn't work",
			Message: "It may have expired or been used already. Sign in; if your email still needs confirming, you'll be offered a new link.",
			Return:  ret,
			Form:    a.loginForm(ret, ""),
		})
	}
	token := r.URL.Query().Get("token")
	if !gridToken(token) {
		badLink()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), gridTimeout)
	defer cancel()
	endpoint := a.headless.AccountAPI + "/api/auth/verify/" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	status := 0
	if err == nil {
		var res *http.Response
		if res, err = a.cfg.HTTPClient.Do(req); err == nil {
			status = res.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxGridReplyBytes))
			_ = res.Body.Close()
		}
	}
	switch {
	case err != nil || status >= 500:
		a.cfg.Logf("webauth: grid verify: status=%d", status)
		a.accountScreen(w, http.StatusServiceUnavailable, accountView{
			Title:   "We couldn't confirm your email",
			Message: a.headless.Product + " couldn't reach the sign-in service. Open the link from your email again in a minute.",
			Return:  ret,
		})
	case status >= 200 && status < 300:
		http.Redirect(w, r, LoginPath+"?confirmed=1", http.StatusSeeOther)
	default:
		if status >= 400 {
			a.cfg.Logf("webauth: grid verify: status=%d", status)
		}
		badLink()
	}
}

// HandleStylesheet serves GET /auth/account.css, the package's neutral account
// page stylesheet.
func (a *Auth) HandleStylesheet(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !a.SameOrigin(r) {
		http.Error(w, "Same-origin POST required", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		NoStore(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(accountCSS)
}
