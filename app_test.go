package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testClientID = "candidate-confidential"
	testSecret   = "a-secret"
	testSubject  = "c0ffee00-0000-4000-8000-000000000000"
)

// fakeBroker is an issuer with discovery, keys and a token endpoint. A test
// plays the authorization endpoint itself, with issueCode.
type fakeBroker struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]grant
	// nonce, when set, replaces the nonce of every ID token.
	nonce string
}

type grant struct {
	challenge string
	nonce     string
}

func newFakeBroker(t *testing.T) *fakeBroker {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBroker{t: t, key: key, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		issuer := b.server.URL
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/auth",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/keys",
			"end_session_endpoint":                  issuer + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("POST /token", b.token)
	b.server = httptest.NewServer(mux)
	t.Cleanup(b.server.Close)
	return b
}

// token answers as the Broker does, and fails the test on any request that
// is not the one x/oauth2 sends with AuthStyleInHeader.
func (b *fakeBroker) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok || id != testClientID || secret != testSecret {
		b.t.Errorf("the token request authenticates as %q:%q, not in the header", id, secret)
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		b.t.Errorf("parse token form: %v", err)
		http.Error(w, `{"error":"invalid_request"}`, http.StatusInternalServerError)
		return
	}
	if r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
		b.t.Errorf("the token request also names the client in the form: %v", r.PostForm)
	}
	b.mu.Lock()
	g, known := b.codes[r.PostForm.Get("code")]
	delete(b.codes, r.PostForm.Get("code"))
	nonce := g.nonce
	if b.nonce != "" {
		nonce = b.nonce
	}
	b.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !known || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	idToken, err := b.idToken(nonce)
	if err != nil {
		b.t.Errorf("sign ID token: %v", err)
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "an-access-token",
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     idToken,
	})
}

func (b *fakeBroker) idToken(nonce string) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: b.key},
		(&jose.SignerOptions{}).WithHeader("kid", "k"),
	)
	if err != nil {
		return "", err
	}
	now := time.Now()
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   b.server.URL,
		Subject:  testSubject,
		Audience: jwt.Audience{testClientID},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(5 * time.Minute)),
	}).Claims(map[string]any{"nonce": nonce, "email": "ada@example.org"}).Serialize()
	if err != nil {
		return "", err
	}
	return raw, nil
}

// issueCode is what the Broker does once the Person has signed in.
func (b *fakeBroker) issueCode(authorization *url.URL) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	code := RandomToken()
	query := authorization.Query()
	b.codes[code] = grant{challenge: query.Get("code_challenge"), nonce: query.Get("nonce")}
	return code
}

type testApp struct {
	app    *App
	server *httptest.Server
	broker *fakeBroker
	mu     sync.Mutex
	now    time.Time
}

func (ta *testApp) clock() time.Time {
	ta.mu.Lock()
	defer ta.mu.Unlock()
	return ta.now
}

func (ta *testApp) advance(d time.Duration) {
	ta.mu.Lock()
	defer ta.mu.Unlock()
	ta.now = ta.now.Add(d)
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	broker := newFakeBroker(t)
	ta := &testApp{broker: broker, now: time.Now()}
	ta.server = httptest.NewUnstartedServer(nil)
	base := "http://" + ta.server.Listener.Addr().String()
	config := Config{
		Issuer:       broker.server.URL,
		ClientID:     testClientID,
		ClientSecret: testSecret,
		BaseURL:      base,
		RedirectURI:  base + "/callback",
	}
	app, err := NewApp(context.Background(), config, broker.server.Client(), ta.clock)
	if err != nil {
		t.Fatal(err)
	}
	ta.app = app
	ta.server.Config.Handler = app.Handler()
	ta.server.Start()
	t.Cleanup(ta.server.Close)
	return ta
}

// browser keeps cookies and never follows a redirect, so each test reads
// every answer.
type browser struct {
	t      *testing.T
	client *http.Client
}

func newBrowser(t *testing.T) *browser {
	jar := newJar()
	return &browser{t: t, client: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b *browser) do(method, target string) (*http.Response, string) {
	b.t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	response, err := b.client.Do(request)
	if err != nil {
		b.t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response, string(body)
}

func location(t *testing.T, response *http.Response) *url.URL {
	t.Helper()
	target, err := response.Location()
	if err != nil {
		t.Fatalf("answer %d has no Location: %v", response.StatusCode, err)
	}
	return target
}

// leaveForTheBroker presses "Sign in with Ibercivis" and returns the
// authorization request.
func (ta *testApp) leaveForTheBroker(t *testing.T, b *browser) *url.URL {
	t.Helper()
	response, _ := b.do("GET", ta.server.URL+"/login")
	if response.StatusCode != http.StatusFound {
		t.Fatalf("/login answers %d", response.StatusCode)
	}
	return location(t, response)
}

func (ta *testApp) callback(t *testing.T, b *browser, code, state string) (*http.Response, string) {
	t.Helper()
	query := url.Values{"code": {code}, "state": {state}}
	return b.do("GET", ta.server.URL+"/callback?"+query.Encode())
}

func (ta *testApp) signIn(t *testing.T, b *browser) {
	t.Helper()
	authorization := ta.leaveForTheBroker(t, b)
	response, body := ta.callback(t, b, ta.broker.issueCode(authorization), authorization.Query().Get("state"))
	if response.StatusCode != http.StatusSeeOther || location(t, response).Path != "/account" {
		t.Fatalf("the callback answers %d: %s", response.StatusCode, body)
	}
}

func TestLoginAsksForTheCodeFlowWithPKCES256AndANonce(t *testing.T) {
	ta := newTestApp(t)
	authorization := ta.leaveForTheBroker(t, newBrowser(t))
	query := authorization.Query()

	if got := authorization.Scheme + "://" + authorization.Host + authorization.Path; got != ta.broker.server.URL+"/auth" {
		t.Errorf("the request goes to %s", got)
	}
	want := map[string]string{
		"client_id":             testClientID,
		"redirect_uri":          ta.server.URL + "/callback",
		"response_type":         "code",
		"scope":                 "openid email",
		"code_challenge_method": "S256",
	}
	for name, value := range want {
		if query.Get(name) != value {
			t.Errorf("%s is %q, not %q", name, query.Get(name), value)
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if len(query.Get(name)) < 43 {
			t.Errorf("%s is %q, shorter than 256 bits", name, query.Get(name))
		}
	}
}

func TestSignInShowsTheAccountIdentifier(t *testing.T) {
	ta := newTestApp(t)
	b := newBrowser(t)
	ta.signIn(t, b)

	response, body := b.do("GET", ta.server.URL+"/account")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("/account answers %d", response.StatusCode)
	}
	if !strings.Contains(body, `<code id="account-id">`+testSubject+`</code>`) {
		t.Errorf("/account does not show the subject:\n%s", body)
	}
}

func TestCallbackRefusesAnotherState(t *testing.T) {
	ta := newTestApp(t)
	b := newBrowser(t)
	authorization := ta.leaveForTheBroker(t, b)

	response, _ := ta.callback(t, b, ta.broker.issueCode(authorization), "not-the-state")

	ta.expectRefused(t, b, response)
}

func TestCallbackRefusesAnIDTokenWithAnotherNonce(t *testing.T) {
	ta := newTestApp(t)
	ta.broker.nonce = "another-sign-in's-nonce"
	b := newBrowser(t)
	authorization := ta.leaveForTheBroker(t, b)

	response, _ := ta.callback(t, b, ta.broker.issueCode(authorization), authorization.Query().Get("state"))

	ta.expectRefused(t, b, response)
}

func TestCallbackRefusesTheSameAnswerTwice(t *testing.T) {
	ta := newTestApp(t)
	b := newBrowser(t)
	authorization := ta.leaveForTheBroker(t, b)
	pending, _ := b.client.Jar.(*jar).get(pendingCookie)
	code, state := ta.broker.issueCode(authorization), authorization.Query().Get("state")
	first, body := ta.callback(t, b, code, state)
	if first.StatusCode != http.StatusSeeOther || location(t, first).Path != "/account" {
		t.Fatalf("the first callback answers %d: %s", first.StatusCode, body)
	}

	replayed := newBrowser(t)
	replayed.client.Jar.(*jar).set(pendingCookie, pending)
	// A fresh code, so that only the pending sign-in can refuse the replay.
	response, _ := ta.callback(t, replayed, ta.broker.issueCode(authorization), state)

	ta.expectRefused(t, replayed, response)
}

func TestCallbackRefusesASignInThatStartedInAnotherBrowser(t *testing.T) {
	ta := newTestApp(t)
	authorization := ta.leaveForTheBroker(t, newBrowser(t))
	other := newBrowser(t)

	response, _ := ta.callback(t, other, ta.broker.issueCode(authorization), authorization.Query().Get("state"))

	ta.expectRefused(t, other, response)
}

func (ta *testApp) expectRefused(t *testing.T, b *browser, response *http.Response) {
	t.Helper()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("the callback answers %d, not 400", response.StatusCode)
	}
	if account, _ := b.do("GET", ta.server.URL+"/account"); account.StatusCode == http.StatusOK {
		t.Error("the refused sign-in left a session")
	}
}

func TestSignOutEndsTheSessionHereThenAtTheBroker(t *testing.T) {
	ta := newTestApp(t)
	b := newBrowser(t)
	ta.signIn(t, b)
	session, _ := b.client.Jar.(*jar).get(sessionCookie)
	stored, ok := ta.app.store.Session(session)
	if !ok {
		t.Fatal("the signed-in session is not in the store")
	}
	rawIDToken := stored.RawIDToken

	response, _ := b.do("POST", ta.server.URL+"/sign-out")

	target := location(t, response)
	if got := target.Scheme + "://" + target.Host + target.Path; got != ta.broker.server.URL+"/logout" {
		t.Errorf("the sign-out goes to %s", got)
	}
	want := map[string]string{
		"id_token_hint":            rawIDToken,
		"post_logout_redirect_uri": ta.server.URL,
		"client_id":                testClientID,
	}
	for name, value := range want {
		if got := target.Query().Get(name); got != value {
			t.Errorf("%s is %q, not %q", name, got, value)
		}
	}
	// The session is gone on the server, not only in the browser.
	gone := newBrowser(t)
	gone.client.Jar.(*jar).set(sessionCookie, session)
	if account, _ := gone.do("GET", ta.server.URL+"/account"); account.StatusCode == http.StatusOK {
		t.Error("the session still opens /account after the sign-out")
	}
}

func TestTheSessionEndsTenHoursAfterTheSignIn(t *testing.T) {
	ta := newTestApp(t)
	b := newBrowser(t)
	ta.signIn(t, b)

	ta.advance(SessionLifetime - time.Second)
	if account, _ := b.do("GET", ta.server.URL+"/account"); account.StatusCode != http.StatusOK {
		t.Fatalf("/account answers %d a second before the end", account.StatusCode)
	}
	ta.advance(time.Second)
	if account, _ := b.do("GET", ta.server.URL+"/account"); account.StatusCode == http.StatusOK {
		t.Error("/account still answers once the lifetime is over")
	}
}

func TestAPendingSignInExpires(t *testing.T) {
	now := time.Now()
	store := NewStore(func() time.Time { return now })
	id := store.StartPending(Pending{State: "a-state"})

	now = now.Add(PendingLifetime)

	if _, ok := store.TakePending(id, "a-state"); ok {
		t.Error("the pending sign-in is still there once its lifetime is over")
	}
}

func TestTheCookiesAreHttpOnlyAndLax(t *testing.T) {
	ta := newTestApp(t)
	response, _ := newBrowser(t).do("GET", ta.server.URL+"/login")

	for _, cookie := range response.Cookies() {
		if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
			t.Errorf("%s is set as %q", cookie.Name, cookie.Raw)
		}
	}
}

func TestAnonymousPagesNeedNoAccount(t *testing.T) {
	ta := newTestApp(t)
	for _, path := range []string{"/", "/sign-in"} {
		if response, _ := newBrowser(t).do("GET", ta.server.URL+path); response.StatusCode != http.StatusOK {
			t.Errorf("%s answers %d", path, response.StatusCode)
		}
	}
	response, _ := newBrowser(t).do("GET", ta.server.URL+"/account")
	if response.StatusCode != http.StatusSeeOther || location(t, response).Path != "/sign-in" {
		t.Errorf("/account without a session answers %d", response.StatusCode)
	}
}

func TestNewAppRefusesInvalidURLs(t *testing.T) {
	broker := newFakeBroker(t)
	for _, base := range []string{"", "://bad", "/relative", "ftp://example.org:3050"} {
		config := Config{
			Issuer:       broker.server.URL,
			ClientID:     testClientID,
			ClientSecret: testSecret,
			BaseURL:      base,
			RedirectURI:  "http://localhost:3050/callback",
		}
		if _, err := NewApp(context.Background(), config, broker.server.Client(), time.Now); err == nil {
			t.Errorf("NewApp accepted invalid BaseURL %q", base)
		}
	}

	for _, endSession := range []string{"://bad", "/relative", "javascript:alert(1)"} {
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                server.URL,
				"authorization_endpoint":                server.URL + "/auth",
				"token_endpoint":                        server.URL + "/token",
				"jwks_uri":                              server.URL + "/keys",
				"end_session_endpoint":                  endSession,
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		}))
		t.Cleanup(server.Close)

		config := Config{
			Issuer:       server.URL,
			ClientID:     testClientID,
			ClientSecret: testSecret,
			BaseURL:      "http://localhost:3050",
			RedirectURI:  "http://localhost:3050/callback",
		}
		if _, err := NewApp(context.Background(), config, server.Client(), time.Now); err == nil {
			t.Errorf("NewApp accepted invalid end_session_endpoint %q", endSession)
		}
	}
}

func TestConfigFromEnvStripsTrailingSlashForDefaultRedirectURI(t *testing.T) {
	t.Setenv("EXAMPLE_BASE_URL", "http://localhost:3050/")
	t.Setenv("EXAMPLE_REDIRECT_URI", "")

	config := ConfigFromEnv()

	if config.BaseURL != "http://localhost:3050/" {
		t.Errorf("BaseURL is %q, not %q", config.BaseURL, "http://localhost:3050/")
	}
	if config.RedirectURI != "http://localhost:3050/callback" {
		t.Errorf("RedirectURI is %q, not %q", config.RedirectURI, "http://localhost:3050/callback")
	}
}

// jar is a cookie jar for one host that a test can read and write by name.
type jar struct {
	mu      sync.Mutex
	cookies map[string]string
}

func newJar() *jar { return &jar{cookies: map[string]string{}} }

func (j *jar) SetCookies(_ *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range cookies {
		if c.MaxAge < 0 {
			delete(j.cookies, c.Name)
		} else {
			j.cookies[c.Name] = c.Value
		}
	}
}

func (j *jar) Cookies(*url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*http.Cookie
	for name, value := range j.cookies {
		out = append(out, &http.Cookie{Name: name, Value: value})
	}
	return out
}

func (j *jar) get(name string) (string, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	value, ok := j.cookies[name]
	return value, ok
}

func (j *jar) set(name, value string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies[name] = value
}
