package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "example_session"
	pendingCookie = "example_pending"
)

// App signs a Person in at the Broker with the authorization code flow, PKCE
// S256 and a nonce, and keeps the session on its own server. The browser never
// receives a token from the Broker.
type App struct {
	config       Config
	client       *http.Client
	oauth        oauth2.Config
	verifier     *oidc.IDTokenVerifier
	secureCookie bool
	endSession   url.URL
	store        *Store
}

// NewApp reads the Broker's discovery document, so the Broker has to be up.
// go-oidc refuses a document whose issuer is not exactly the configured one.
func NewApp(ctx context.Context, config Config, client *http.Client, now func() time.Time) (*App, error) {
	base, err := url.Parse(config.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("base URL %q: %w", config.BaseURL, err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("base URL %q must be an http or https URL with a host", config.BaseURL)
	}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery at %s: %w", config.Issuer, err)
	}
	var discovered struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := provider.Claims(&discovered); err != nil {
		return nil, fmt.Errorf("discovery at %s: %w", config.Issuer, err)
	}
	if discovered.EndSession == "" {
		return nil, fmt.Errorf("discovery at %s names no end_session_endpoint", config.Issuer)
	}
	endSession, err := url.Parse(discovered.EndSession)
	if err != nil {
		return nil, fmt.Errorf("discovery at %s has an invalid end_session_endpoint %q: %w", config.Issuer, discovered.EndSession, err)
	}
	if (endSession.Scheme != "http" && endSession.Scheme != "https") || endSession.Host == "" {
		return nil, fmt.Errorf("discovery at %s has an invalid end_session_endpoint %q", config.Issuer, discovered.EndSession)
	}
	endpoint := provider.Endpoint()
	// The Broker accepts the secret in the form too. The header is what
	// x/oauth2 tries first, and fixing it saves a failed request.
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return &App{
		config: config,
		client: client,
		oauth: oauth2.Config{
			ClientID:     config.ClientID,
			ClientSecret: config.ClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  config.RedirectURI,
			// The Broker gives no `profile` scope to any client.
			Scopes: []string{oidc.ScopeOpenID, "email"},
		},
		verifier: provider.Verifier(&oidc.Config{
			ClientID: config.ClientID,
			Now:      now,
		}),
		secureCookie: base.Scheme == "https",
		endSession:   *endSession,
		store:        NewStore(now),
	}, nil
}

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /sign-in", a.signInPage)
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /callback", a.callback)
	mux.HandleFunc("GET /account", a.account)
	mux.HandleFunc("POST /sign-out", a.signOut)
	return mux
}

func (a *App) session(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, false
	}
	return a.store.Session(cookie.Value)
}

func (a *App) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   a.secureCookie,
		// Lax, so that the cookie comes back with the Broker's redirect to
		// the callback, and not with a POST from another site to /sign-out.
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) clearCookie(w http.ResponseWriter, name string) {
	a.setCookie(w, name, "", -time.Second)
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	_, signedIn := a.session(r)
	render(w, http.StatusOK, homePage, map[string]any{"SignedIn": signedIn})
}

func (a *App) signInPage(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, signInPage, nil)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	pending := Pending{State: RandomToken(), Nonce: RandomToken(), Verifier: oauth2.GenerateVerifier()}
	a.setCookie(w, pendingCookie, a.store.StartPending(pending), PendingLifetime)
	target := a.oauth.AuthCodeURL(
		pending.State,
		oauth2.S256ChallengeOption(pending.Verifier),
		oidc.Nonce(pending.Nonce),
	)
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(pendingCookie)
	if err != nil {
		a.refuse(w, "This sign-in did not start in this browser.", err)
		return
	}
	query := r.URL.Query()
	pending, ok := a.store.TakePending(cookie.Value, query.Get("state"))
	if !ok {
		a.refuse(w, "This sign-in has expired, it already came back once, or this browser started another one after it.", nil)
		return
	}
	a.clearCookie(w, pendingCookie)
	if reason := query.Get("error"); reason != "" {
		a.refuse(w, "The Broker did not sign you in.", errors.New(reason))
		return
	}

	ctx := oidc.ClientContext(r.Context(), a.client)
	token, err := a.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		a.refuse(w, "The Broker refused to redeem the code.", err)
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		a.refuse(w, "The Broker sent no ID token.", nil)
		return
	}
	idToken, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		a.refuse(w, "The ID token is not valid.", err)
		return
	}
	// go-oidc leaves the nonce to the application.
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(pending.Nonce)) != 1 {
		a.refuse(w, "The ID token is not for this sign-in.", nil)
		return
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := idToken.Claims(&claims); err != nil {
		a.refuse(w, "The ID token is not valid.", err)
		return
	}

	id := a.store.StartSession(Session{Subject: idToken.Subject, Email: claims.Email, RawIDToken: raw})
	a.setCookie(w, sessionCookie, id, SessionLifetime)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (a *App) refuse(w http.ResponseWriter, reason string, cause error) {
	if cause != nil {
		log.Printf("sign-in refused: %s: %v", reason, cause)
	}
	render(w, http.StatusBadRequest, refusedPage, map[string]any{"Reason": reason})
}

func (a *App) account(w http.ResponseWriter, r *http.Request) {
	session, ok := a.session(r)
	if !ok {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, accountPage, session)
}

// signOut ends the session here first, so that a Person who never comes back
// from the Broker is still signed out of the example. Then it ends the
// Broker's session.
func (a *App) signOut(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.clearCookie(w, sessionCookie)
	session, ok := a.store.EndSession(cookie.Value)
	if !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	target := a.endSession
	query := target.Query()
	query.Set("id_token_hint", session.RawIDToken)
	query.Set("post_logout_redirect_uri", a.config.BaseURL)
	query.Set("client_id", a.config.ClientID)
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

var (
	layout = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Citizen Science Federation example</title></head>
<body>
<h1>Citizen Science Federation example</h1>
{{template "body" .}}
</body>
</html>`

	homePage = page(`{{define "body"}}
<p>Anyone can read this page without an account.</p>
{{if .SignedIn}}<p><a href="/account">Your account</a></p>
{{else}}<p><a href="/sign-in">Sign in</a></p>{{end}}
{{end}}`)

	signInPage = page(`{{define "body"}}
<p>This example has no accounts of its own.</p>
<p><a href="/login">Sign in with Ibercivis</a></p>
{{end}}`)

	accountPage = page(`{{define "body"}}
<p>Your account identifier: <code id="account-id">{{.Subject}}</code></p>
<p>Your email address: {{.Email}}</p>
<form method="post" action="/sign-out"><button type="submit">Sign out</button></form>
{{end}}`)

	refusedPage = page(`{{define "body"}}
<p>{{.Reason}}</p>
<p><a href="/sign-in">Sign in again</a></p>
{{end}}`)
)

func page(body string) *template.Template {
	return template.Must(template.Must(template.New("layout").Parse(layout)).Parse(body))
}

func render(w http.ResponseWriter, status int, t *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}
