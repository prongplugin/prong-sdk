// Package oauth signs your users in to the servers a Prong plan names, as the MCP Go SDK's auth.OAuthHandler: by your
// client metadata document (CIMD), a client each install registers for itself (DCR), a pre-registered client,
// a customer's client, or a client your agent registered itself, with PKCE, the plan's scopes, and access tokens
// refreshed one at a time per install before they expire. What it keeps goes in your Store.
//
// Give the handler to the transport. When the server asks for a sign-in, the handler sends the user to sign in with
// Options.Redirect. A command-line agent waits there for its loopback redirect URL and returns the code, and the
// transport carries on; a backend hands the URL to its UI and returns nil, the connection fails with
// ErrSignInStarted, and its redirect URL finishes the sign-in with Handler.Finish, after which a new connection
// is signed in.
//
//	h, err := oauth.NewHandler(oauth.Options{Store: store, Install: userID + ":" + server, SignIn: &p.Servers[server].SignIn,
//		RedirectURL: redirectURL, ClientMetadataURL: documentURL, Redirect: sendUser})
//	transport := &mcp.StreamableClientTransport{Endpoint: url, OAuthHandler: h}
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/plugin"
)

// RefreshEarly is how long before an access token expires the handler refreshes it, unless Options.RefreshBefore
// says otherwise.
const RefreshEarly = time.Minute

// The keys a Handler keeps an install's sign-in under.
const (
	keyClient    = "client"
	keyTokens    = "tokens"
	keyVerifier  = "verifier"
	keyState     = "state"
	keyDiscovery = "discovery"
)

// ErrSignInStarted is what Authorize fails with when Options.Redirect handed the sign-in off rather than waiting for
// it: finish it with Handler.Finish at your redirect URL.
var ErrSignInStarted = errors.New("oauth: the user was sent to sign in")

// SignInError is a sign-in the handler can't make as the plan asks, found before anything was sent.
type SignInError struct{ msg string }

func (e *SignInError) Error() string { return "oauth: " + e.msg }

func refuse(msg string) error { return &SignInError{msg: msg} }

// Client is a client an install signs in with: its ID, its secret where it has one, and the authorization server it's
// registered with.
type Client struct {
	ID     string `json:"client_id"`
	Secret string `json:"client_secret,omitempty"`
	// TokenAuth is how the client was registered to send its secret: client_secret_basic or client_secret_post.
	TokenAuth string `json:"token_endpoint_auth_method,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	// Supplied is set by SetClient: a client the authorization server refuses is forgotten, and another registered,
	// unless it was supplied.
	Supplied bool `json:"supplied,omitempty"`
}

// AgentClient is a client your agent registered with a provider, as your own config holds it.
type AgentClient struct {
	// Issuer is the authorization server the client is registered with: its secret goes nowhere else.
	Issuer string
	// Secret is the client secret, for a confidential client. Empty for a public one.
	Secret string
	// TokenAuth is how the client was registered to send its secret, when the provider asked: client_secret_basic or
	// client_secret_post.
	TokenAuth string
}

// Tokens are an install's tokens, stamped with the authorization server that gave them.
type Tokens struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Scope        *string   `json:"scope,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	Issuer       string    `json:"issuer,omitempty"`
	// Client is the one Adopt was given with these tokens, set by Adopt. It refreshes and revokes them, and nothing
	// else: a new sign-in, which may come back to another redirect URL than it's registered with, takes the plan's.
	Client *Client `json:"client,omitempty"`
}

// discovery is where discovery found a server's authorization server, and what both said of themselves.
type discovery struct {
	// AuthorizationServer is the URL discovery found the authorization server at.
	AuthorizationServer string `json:"authorizationServer"`
	// Resource is the server's resource identifier (RFC 8707), and Scopes the scopes it lists.
	Resource string   `json:"resource"`
	Scopes   []string `json:"scopes,omitempty"`
	// Metadata is nil when the authorization server publishes none.
	Metadata *oauthex.AuthServerMeta `json:"metadata,omitempty"`
}

func (d *discovery) endpoint(name string) string {
	m := d.Metadata
	switch {
	case m != nil && name == "authorize":
		return m.AuthorizationEndpoint
	case m != nil && name == "token":
		return m.TokenEndpoint
	case m != nil:
		return m.RegistrationEndpoint
	}
	// The endpoints the MCP specification of 2025-03-26 names for a server without metadata.
	u, err := url.Parse(d.AuthorizationServer)
	if err != nil {
		return ""
	}
	return u.ResolveReference(&url.URL{Path: "/" + name}).String()
}

// Authorization is where to send the user to sign in, and the sign-in's OAuth state.
type Authorization struct {
	URL   string
	State string
}

// Callback is what your redirect URL received: the code, the state, and iss where the authorization server sent it
// (RFC 9207).
type Callback struct {
	Code, State, Iss string
}

// Options are what NewHandler signs an install in with.
type Options struct {
	Store Store
	// Install is the key the store keeps this install's sign-in under: one per user and server.
	Install string
	// SignIn is the server's signIn from Prong's plan, which says how to register. Leave it nil for a server connected
	// by URL alone: the handler then offers your client metadata document where the authorization server takes one,
	// and registers by DCR where it doesn't. For customerRegistered, give the install the customer's client with
	// Handler.SetClient before it signs in.
	SignIn *plan.SignIn
	// RedirectURL is where the authorization server sends the user back to, with the code and state. Give each plugin
	// its own, its path ending in the plugin's name, and refuse there a state that's another plugin's: an authorization
	// server sends a code only to a redirect URL the client registered, so one plugin's sign-in can't then be finished
	// through another's.
	RedirectURL string
	// ClientMetadataURL is your client metadata document's https URL, your client ID wherever you sign in by CIMD.
	ClientMetadataURL string
	// ClientMetadata is what your client says of itself to DCR. RedirectURIs defaults to RedirectURL, and it's a public
	// client using the authorization code and refresh token grants unless you say otherwise. The plan's scopes replace
	// Scope.
	ClientMetadata oauthex.ClientRegistrationMetadata
	// Redirect sends the user to sign in. Return the callback your redirect URL received to finish the sign-in now,
	// as a command-line agent waiting on a loopback redirect URL does; or return nil, having handed the URL to your
	// UI, and finish it later with Handler.Finish.
	Redirect func(ctx context.Context, a Authorization) (*Callback, error)
	// AgentClients finds a client your agent registered itself, for a plan's agentRegistered sign-in, by the ID the
	// plan names, or nil when you hold none.
	AgentClients func(clientID string) *AgentClient
	// HostClients finds your own client for a plan's hostClient sign-in, with its ID, or nil.
	HostClients func(c plan.HostClient) (clientID string, client *AgentClient)
	// HTTPClient makes the handler's requests: discovery, registration and the token endpoint's. http.DefaultClient
	// unless given.
	HTTPClient *http.Client
	// RefreshBefore is how long before the access token expires Tokens refreshes it: RefreshEarly unless given. A host
	// that hands the tokens to something else to call the server with, and refreshes them on a schedule, gives at
	// least its interval, so they don't expire between its refreshes.
	RefreshBefore time.Duration
}

// Handler signs one install in to one server. It's the go-sdk's auth.OAuthHandler, and safe for concurrent use.
type Handler struct {
	o        Options
	store    Store
	use      plugin.Registration
	scope    string
	document string
	http     *http.Client
	early    time.Duration
	// agent is the client your agent holds for an agentRegistered or hostClient sign-in, with its ID.
	agentID string
	agent   *AgentClient
}

var _ auth.OAuthHandler = (*Handler)(nil)

// NewHandler is a handler for one install, as its plan's signIn says.
func NewHandler(o Options) (*Handler, error) {
	if o.Store == nil || o.Install == "" || o.RedirectURL == "" || o.Redirect == nil {
		return nil, errors.New("oauth: Store, Install, RedirectURL and Redirect are required")
	}
	h := &Handler{o: o, store: o.Store, http: o.HTTPClient, early: o.RefreshBefore}
	if h.http == nil {
		h.http = http.DefaultClient
	}
	if h.early <= 0 {
		h.early = RefreshEarly
	}
	if o.SignIn != nil {
		h.use = o.SignIn.Use
		h.scope = strings.Join(o.SignIn.Scopes, " ")
	}
	// Offered only where the plan picked CIMD, or to a server connected by URL; otherwise it would go ahead of DCR.
	if o.SignIn == nil || h.use == plugin.RegistrationCIMD {
		h.document = o.ClientMetadataURL
	}
	switch h.use {
	case plugin.RegistrationAgentRegistered:
		h.agentID = o.SignIn.ClientID
		if h.agentID != "" && o.AgentClients != nil {
			h.agent = o.AgentClients(h.agentID)
		}
	case plugin.RegistrationHostClient:
		if o.SignIn.HostClient != nil && o.HostClients != nil {
			h.agentID, h.agent = o.HostClients(*o.SignIn.HostClient)
		}
	}
	return h, nil
}

func (h *Handler) get(ctx context.Context, key string, v any) (bool, error) {
	b, err := h.store.Get(ctx, h.o.Install, key)
	if err != nil || b == nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("oauth: the store's %s: %w", key, err)
	}
	return true, nil
}

func (h *Handler) set(ctx context.Context, key string, v any) error {
	if v == nil {
		return h.store.Set(ctx, h.o.Install, key, nil)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return h.store.Set(ctx, h.o.Install, key, b)
}

// SetClient gives the install the client it signs in with, such as a customer's own for a customerRegistered sign-in.
// A client with a secret needs its Issuer: it signs in only there.
func (h *Handler) SetClient(ctx context.Context, c Client) error {
	if c.Secret != "" && c.Issuer == "" {
		return errors.New("oauth: a client with a secret needs the issuer it's registered with")
	}
	c.Supplied = true
	return h.store.Lock(ctx, h.o.Install, func(ctx context.Context) error { return h.set(ctx, keyClient, &c) })
}

// SignedIn says whether the install has tokens. Some servers list their tools to anyone and answer 401 only when one
// is called, so for a plan whose signIn is oauth, a connection that worked doesn't say its user signed in: check this
// before you count the plugin as installed.
func (h *Handler) SignedIn(ctx context.Context) (bool, error) {
	var t Tokens
	return h.get(ctx, keyTokens, &t)
}

// Adoption is a sign-in made before the install came to Prong, as your own code kept it.
type Adoption struct {
	// ServerURL is the server's URL, from the plan.
	ServerURL string
	// TokenEndpoint is where you refresh these tokens today. The client and tokens are taken only if the server's
	// authorization server still has its token endpoint there.
	TokenEndpoint string
	// Client is the client the tokens were issued to. Its Issuer isn't needed.
	Client Client
	// Tokens are the user's tokens. ExpiresAt is when the access token expires: without it, they're refreshed at their
	// first use.
	Tokens Tokens
}

// Adopt gives the install a sign-in your own code made before it used Prong, so that the user needn't sign in again.
// It says whether the install took it: one that has tokens keeps those, so a migration that runs twice doesn't put
// back a refresh token since rotated. Stop refreshing the tokens yourself first, since many providers end the grant
// when a rotated refresh token is used again.
//
// It fails with a *SignInError where the tokens can't be used through Prong's plan: the server's authorization server
// has another token endpoint, or the plan signs in with a client your agent holds and the tokens are another's. Then
// leave the install as it is until its user signs in again.
func (h *Handler) Adopt(ctx context.Context, a Adoption) (bool, error) {
	if a.ServerURL == "" || a.TokenEndpoint == "" || a.Client.ID == "" || a.Tokens.AccessToken == "" {
		return false, errors.New("oauth: ServerURL, TokenEndpoint, Client.ID and Tokens.AccessToken are required")
	}
	held := h.use == plugin.RegistrationAgentRegistered || h.use == plugin.RegistrationHostClient
	if held && a.Client.ID != h.agentID {
		return false, refuse("the plan signs in with another client than the one these tokens were issued to")
	}
	d, err := h.discover(ctx, nil, a.ServerURL)
	if err != nil {
		return false, err
	}
	if at := d.endpoint("token"); at != a.TokenEndpoint {
		return false, refuse(fmt.Sprintf("the server's token endpoint is %s, not %s, which gave these tokens", at, a.TokenEndpoint))
	}
	c, t := a.Client, a.Tokens
	c.Issuer, t.Issuer = d.AuthorizationServer, d.AuthorizationServer
	if t.TokenType == "" {
		t.TokenType = "Bearer"
	}
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = time.Now()
	}
	t.Client = nil
	customers := h.use == plugin.RegistrationCustomerRegistered
	if !held && !customers {
		t.Client = &c
	}
	taken := false
	err = h.store.Lock(ctx, h.o.Install, func(ctx context.Context) error {
		var kept Tokens
		if ok, err := h.get(ctx, keyTokens, &kept); err != nil || ok {
			return err
		}
		if err := h.set(ctx, keyDiscovery, d); err != nil {
			return err
		}
		if customers {
			if err := h.set(ctx, keyClient, &c); err != nil {
				return err
			}
		}
		taken = true
		return h.set(ctx, keyTokens, &t)
	})
	return taken && err == nil, err
}

// TokenSource is the install's tokens for the transport, refreshed first when they expire within RefreshBefore, or nil
// when it has none, so the server's 401 starts a sign-in.
func (h *Handler) TokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	t, err := h.Tokens(ctx)
	if err != nil || t == nil {
		return nil, err
	}
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: t.AccessToken, TokenType: t.TokenType}), nil
}

// Tokens is the install's tokens, or nil, refreshing them first, under the store's lock, when the access token expires
// within RefreshBefore. A refresh the authorization server refuses for good deletes them, so the next request signs in
// again. One that fails for another reason (the network, or the authorization server's own trouble) leaves them, and
// Tokens fails with that reason once the access token has expired: the user needn't sign in again, so try later.
func (h *Handler) Tokens(ctx context.Context) (*Tokens, error) {
	var t Tokens
	ok, err := h.get(ctx, keyTokens, &t)
	if err != nil || !ok {
		return nil, err
	}
	if !h.due(&t) {
		return &t, nil
	}
	var out *Tokens
	var failed error
	err = h.store.Lock(ctx, h.o.Install, func(ctx context.Context) error {
		var current Tokens
		ok, err := h.get(ctx, keyTokens, &current)
		switch {
		case err != nil:
			return err
		case !ok:
			return nil
		case !h.due(&current):
			out = &current
			return nil
		}
		fresh, refused, err := h.refresh(ctx, &current)
		var te *TokenError
		switch {
		case err != nil:
			return err
		case refused == nil:
			out = fresh
		case errors.As(refused, &te) && te.Reconnect:
		case passing(refused) && !time.Now().Before(current.ExpiresAt):
			failed = refused
		default:
			out = &current
		}
		return nil
	})
	if err == nil {
		err = failed
	}
	return out, err
}

// passing says a refresh failed for a reason that isn't the sign-in's, so it may work later.
func passing(err error) bool {
	if te := (*TokenError)(nil); errors.As(err, &te) {
		return te.Status >= 500 || te.Status == http.StatusTooManyRequests
	}
	var refused *SignInError
	return !errors.As(err, &refused)
}

// Refresh refreshes the install's tokens now, whenever they expire, under the store's lock, and gives the new ones, or
// nil when it has none. If another refresh finished while it waited for the lock, it gives that one's tokens rather
// than refresh again. A refresh the authorization server refuses for good deletes the tokens and fails with a
// *TokenError whose Reconnect is set; one it can't make fails with a *SignInError, and any other failure leaves them.
func (h *Handler) Refresh(ctx context.Context) (*Tokens, error) {
	var before Tokens
	ok, err := h.get(ctx, keyTokens, &before)
	if err != nil || !ok {
		return nil, err
	}
	var out *Tokens
	// Kept out of what Lock's fn returns: a store whose lock is a transaction would roll back what refresh forgot.
	var failed error
	err = h.store.Lock(ctx, h.o.Install, func(ctx context.Context) error {
		var current Tokens
		ok, err := h.get(ctx, keyTokens, &current)
		switch {
		case err != nil || !ok:
			return err
		case current.AccessToken != before.AccessToken:
			out = &current
			return nil
		}
		out, failed, err = h.refresh(ctx, &current)
		return err
	})
	if err == nil {
		err = failed
	}
	return out, err
}

func (h *Handler) due(t *Tokens) bool {
	return t.RefreshToken != "" && !t.ExpiresAt.IsZero() && !time.Now().Add(h.early).Before(t.ExpiresAt)
}

// refresh gives the install's refreshed tokens, or why it couldn't refresh them (failed), or the store's error. The
// caller holds the install's lock.
func (h *Handler) refresh(ctx context.Context, current *Tokens) (fresh *Tokens, failed, err error) {
	if current.RefreshToken == "" {
		return nil, refuse("the install's tokens have no refresh token"), nil
	}
	var d discovery
	ok, err := h.get(ctx, keyDiscovery, &d)
	switch {
	case err != nil:
		return nil, nil, err
	case !ok:
		return nil, refuse("the install has no authorization server to refresh at"), nil
	case current.Issuer != "" && !sameIssuer(current.Issuer, d.AuthorizationServer):
		return nil, refuse("the install's tokens are another authorization server's"), nil
	}
	c := current.Client
	if c == nil {
		c, err = h.client(ctx, &d, false)
	}
	if err != nil {
		return nil, err, nil
	}
	if c == nil {
		return nil, refuse("the install has no client to refresh with"), nil
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {current.RefreshToken}}
	if d.Resource != "" {
		form.Set("resource", d.Resource)
	}
	header := http.Header{}
	h.authenticate(c, &d, header, form)
	a, err := tokenRequest(ctx, h.http, d.endpoint("token"), header, form)
	if err != nil {
		if te := (*TokenError)(nil); errors.As(err, &te) {
			if err := h.forgetRefused(ctx, c, te); err != nil {
				return nil, nil, err
			}
			if te.Reconnect {
				return nil, te, h.set(ctx, keyTokens, nil)
			}
		}
		return nil, err, nil
	}
	fresh = tokens(a)
	// An answer without scope means the scope didn't change (RFC 6749 §5.1).
	if fresh.Scope == nil {
		fresh.Scope = current.Scope
	}
	// A provider that doesn't rotate refresh tokens sends none back, and the one it has stays good.
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = current.RefreshToken
	}
	fresh.Issuer, fresh.Client = current.Issuer, current.Client
	if fresh.Issuer == "" {
		fresh.Issuer = d.AuthorizationServer
	}
	if err := h.set(ctx, keyTokens, fresh); err != nil {
		return nil, nil, err
	}
	return fresh, nil, nil
}

func tokens(a *tokenAnswer) *Tokens {
	t := &Tokens{AccessToken: a.AccessToken, TokenType: a.TokenType, RefreshToken: a.RefreshToken, IDToken: a.IDToken,
		Scope: a.Scope}
	if t.TokenType == "" {
		t.TokenType = "Bearer"
	}
	if a.ExpiresIn > 0 {
		t.ExpiresAt = time.Now().Add(time.Duration(a.ExpiresIn) * time.Second)
	}
	return t
}

// Authorize meets a 401 or 403 from the server with a sign-in: it discovers the server's authorization server, finds
// or registers the client the plan says to sign in with, and sends the user to sign in with Options.Redirect. A 403
// that isn't for want of scope isn't a sign-in's to meet, and is left to fail.
func (h *Handler) Authorize(ctx context.Context, req *http.Request, res *http.Response) error {
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
	}()
	challenges, err := oauthex.ParseWWWAuthenticate(res.Header.Values("WWW-Authenticate"))
	if err != nil {
		return fmt.Errorf("oauth: the server's WWW-Authenticate: %w", err)
	}
	if res.StatusCode == http.StatusForbidden && param(challenges, "error") != "insufficient_scope" {
		return nil
	}
	d, err := h.discover(ctx, challenges, req.URL.String())
	if err != nil {
		return err
	}
	// The scope the challenge asks for; else the plan's rather than everything the server lists.
	scope := param(challenges, "scope")
	if scope == "" {
		scope = h.scope
	}
	if scope == "" {
		scope = strings.Join(d.Scopes, " ")
	}
	var a Authorization
	err = h.store.Lock(ctx, h.o.Install, func(ctx context.Context) error {
		var err error
		a, err = h.start(ctx, d, scope)
		return err
	})
	if err != nil {
		return err
	}
	// Without the lock, which the user would otherwise hold for as long as they take to sign in.
	cb, err := h.o.Redirect(ctx, a)
	if err != nil {
		return err
	}
	if cb == nil {
		return ErrSignInStarted
	}
	return h.Finish(ctx, *cb)
}

// start keeps a new sign-in's state and gives where to send the user for it. The caller holds the install's lock.
func (h *Handler) start(ctx context.Context, d *discovery, scope string) (Authorization, error) {
	if err := h.set(ctx, keyDiscovery, d); err != nil {
		return Authorization{}, err
	}
	c, err := h.client(ctx, d, true)
	if err != nil {
		return Authorization{}, err
	}
	verifier := oauth2.GenerateVerifier()
	state := rand.Text()
	if err := h.set(ctx, keyVerifier, verifier); err != nil {
		return Authorization{}, err
	}
	if err := h.set(ctx, keyState, state); err != nil {
		return Authorization{}, err
	}
	u, err := url.Parse(d.endpoint("authorize"))
	if err != nil || u.Scheme == "" {
		return Authorization{}, fmt.Errorf("oauth: the authorization endpoint %q isn't a URL", d.endpoint("authorize"))
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.ID)
	q.Set("redirect_uri", h.o.RedirectURL)
	q.Set("state", state)
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(verifier))
	q.Set("code_challenge_method", "S256")
	if scope != "" {
		q.Set("scope", scope)
	}
	q.Set("resource", d.Resource)
	u.RawQuery = q.Encode()
	return Authorization{URL: u.String(), State: state}, nil
}

// Finish finishes a sign-in with what the redirect URL received: it checks the state is the one this install's
// sign-in was sent with, forgets it, and trades the code for tokens. Check which install a callback is for by its
// state before calling it. It takes the store's lock for the install, so don't call it holding that.
func (h *Handler) Finish(ctx context.Context, cb Callback) error {
	// Kept out of what Lock's fn returns: a store whose lock is a transaction would roll back forgetting the state.
	var failed error
	err := h.store.Lock(ctx, h.o.Install, func(ctx context.Context) (err error) {
		failed, err = h.finish(ctx, cb)
		return err
	})
	if err == nil {
		err = failed
	}
	return err
}

// finish gives why the sign-in couldn't be finished (failed), or the store's error. The caller holds the install's
// lock.
func (h *Handler) finish(ctx context.Context, cb Callback) (failed, err error) {
	var want string
	if ok, err := h.get(ctx, keyState, &want); err != nil {
		return nil, err
	} else if !ok || subtle.ConstantTimeCompare([]byte(want), []byte(cb.State)) != 1 {
		return errors.New("oauth: the state isn't this install's sign-in's"), nil
	}
	if err := h.set(ctx, keyState, nil); err != nil {
		return nil, err
	}
	var verifier string
	if ok, err := h.get(ctx, keyVerifier, &verifier); err != nil {
		return nil, err
	} else if !ok {
		return refuse("no sign-in is under way for this install"), nil
	}
	var d discovery
	if ok, err := h.get(ctx, keyDiscovery, &d); err != nil {
		return nil, err
	} else if !ok {
		return refuse("no sign-in is under way for this install"), nil
	}
	if err := checkIss(&d, cb.Iss); err != nil {
		return err, nil
	}
	c, err := h.client(ctx, &d, false)
	if err != nil {
		return err, nil
	}
	if c == nil {
		return refuse("this install has no client to sign in with"), nil
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {cb.Code}, "redirect_uri": {h.o.RedirectURL},
		"code_verifier": {verifier}, "resource": {d.Resource}}
	header := http.Header{}
	h.authenticate(c, &d, header, form)
	a, err := tokenRequest(ctx, h.http, d.endpoint("token"), header, form)
	if err != nil {
		if te := (*TokenError)(nil); errors.As(err, &te) {
			if err := h.forgetRefused(ctx, c, te); err != nil {
				return nil, err
			}
		}
		return err, nil
	}
	t := tokens(a)
	t.Issuer = d.AuthorizationServer
	if err := h.set(ctx, keyTokens, t); err != nil {
		return nil, err
	}
	return nil, h.set(ctx, keyVerifier, nil)
}

// checkIss checks the authorization response's iss (RFC 9207): it must be there where the server says it sends it,
// and be the server's where it's there. Without metadata, the server's is the URL discovery found it at.
func checkIss(d *discovery, iss string) error {
	want := d.AuthorizationServer
	if d.Metadata != nil {
		if iss == "" && d.Metadata.AuthorizationResponseIssParameterSupported {
			return errors.New("oauth: the authorization response has no iss, which its server says it sends")
		}
		want = d.Metadata.Issuer
	}
	if iss != "" && !sameIssuer(iss, want) {
		return fmt.Errorf("oauth: the authorization response is from %q, not %q", iss, want)
	}
	return nil
}

// forgetRefused drops the client c when that's what the authorization server refused, so the next sign-in registers
// another. A client your agent or its customer supplied stays: only they can replace it.
func (h *Handler) forgetRefused(ctx context.Context, c *Client, te *TokenError) error {
	if te.Code != "invalid_client" && te.Code != "unauthorized_client" || c.Supplied {
		return nil
	}
	switch h.use {
	case plugin.RegistrationAgentRegistered, plugin.RegistrationHostClient, plugin.RegistrationCustomerRegistered:
		return nil
	}
	te.Reconnect = true
	var saved Client
	// An adopted sign-in's client isn't the one the install signs in with.
	if ok, err := h.get(ctx, keyClient, &saved); err != nil || !ok || saved.ID != c.ID || saved.Supplied {
		return err
	}
	return h.set(ctx, keyClient, nil)
}

func (h *Handler) authenticate(c *Client, d *discovery, header http.Header, form url.Values) {
	var supported []string
	if d.Metadata != nil {
		supported = d.Metadata.TokenEndpointAuthMethodsSupported
	}
	authenticate(c, supported, header, form)
}

// client is the client the install signs in with, as the plan says, registering one by DCR if register is set and
// the plan allows it. It's nil when there's none and register isn't set. The caller holds the install's lock.
func (h *Handler) client(ctx context.Context, d *discovery, register bool) (*Client, error) {
	if h.use == plugin.RegistrationAgentRegistered || h.use == plugin.RegistrationHostClient {
		return h.agentClient(d)
	}
	var saved Client
	ok, err := h.get(ctx, keyClient, &saved)
	if err != nil {
		return nil, err
	}
	// The server may have moved to another authorization server, maybe one it controls: a client is used only at the
	// one it's registered with, and one without a secret, which has nothing to give away, wherever.
	switch {
	case ok && (saved.Issuer == "" && saved.Secret == "" || sameIssuer(saved.Issuer, d.AuthorizationServer)):
		return &saved, nil
	case ok && h.use == plugin.RegistrationCustomerRegistered:
		return nil, refuse("the server's authorization server isn't the one the customer's client is registered with")
	}
	issuer := d.AuthorizationServer
	pin := func(c Client) (*Client, error) { return &c, h.set(ctx, keyClient, &c) }
	switch h.use {
	case plugin.RegistrationCIMD:
		if h.document == "" {
			return nil, refuse("the plan signs in with a client metadata document, and Options.ClientMetadataURL is empty")
		}
		if d.Metadata == nil || !d.Metadata.ClientIDMetadataDocumentSupported {
			return nil, refuse("the authorization server doesn't take a client metadata document")
		}
		return pin(Client{ID: h.document, Issuer: issuer})
	case plugin.RegistrationPreregistered:
		if h.o.SignIn.ClientID == "" {
			return nil, refuse("the plan names no pre-registered client")
		}
		return pin(Client{ID: h.o.SignIn.ClientID, Issuer: issuer})
	case plugin.RegistrationCustomerRegistered:
		return nil, refuse("give the install the customer's client with SetClient before it signs in")
	}
	// A new sign-in to a server connected by URL takes the document wherever it's taken, ahead of a client registered
	// before; tokens issued to that client are only good with it.
	if h.o.SignIn == nil && h.document != "" && d.Metadata != nil && d.Metadata.ClientIDMetadataDocumentSupported {
		var t Tokens
		if ok, err := h.get(ctx, keyTokens, &t); err != nil {
			return nil, err
		} else if !ok || t.Client != nil {
			return pin(Client{ID: h.document, Issuer: issuer})
		}
	}
	// Never one another install registered. The server picks its authorization server, so it can name one that isn't
	// its own, where the user has approved that client already and would be given a token for this server unasked.
	if !register {
		return nil, nil
	}
	endpoint := ""
	if d.Metadata != nil {
		endpoint = d.Metadata.RegistrationEndpoint
	} else {
		endpoint = d.endpoint("register")
	}
	if endpoint == "" {
		return nil, refuse("the authorization server registers no clients, and takes no client metadata document")
	}
	m := h.o.ClientMetadata
	if len(m.RedirectURIs) == 0 {
		m.RedirectURIs = []string{h.o.RedirectURL}
	}
	if len(m.GrantTypes) == 0 {
		m.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(m.ResponseTypes) == 0 {
		m.ResponseTypes = []string{"code"}
	}
	if m.TokenEndpointAuthMethod == "" {
		m.TokenEndpointAuthMethod = "none"
	}
	if h.scope != "" {
		m.Scope = h.scope
	}
	r, err := registerClient(ctx, h.http, endpoint, &m)
	if err != nil {
		return nil, err
	}
	return pin(Client{ID: r.ClientID, Secret: r.ClientSecret, TokenAuth: r.TokenEndpointAuthMethod, Issuer: issuer})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// registerClient is oauthex.RegisterClient, but for its errors: those quote the response, which can hold the client's
// secret.
func registerClient(ctx context.Context, hc *http.Client, endpoint string, m *oauthex.ClientRegistrationMetadata) (*oauthex.ClientRegistrationResponse, error) {
	next := hc.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	status := 0
	watched := *hc
	watched.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		res, err := next.RoundTrip(r)
		if err == nil {
			status = res.StatusCode
		}
		return res, err
	})
	r, err := oauthex.RegisterClient(ctx, endpoint, m, &watched)
	var refused *oauthex.ClientRegistrationError
	switch {
	case err == nil:
		return r, nil
	case status == 0:
		return nil, fmt.Errorf("oauth: registering a client: %w", err)
	case errors.As(err, &refused) && wellFormed(refused.ErrorCode):
		return nil, fmt.Errorf("oauth: registering a client: %s (HTTP %d)", refused.ErrorCode, status)
	}
	return nil, fmt.Errorf("oauth: registering a client: the authorization server's answer isn't a registration (HTTP %d)", status)
}

// agentClient is the client your agent holds, sent only where both the URL discovery found the authorization server
// at and the issuer its metadata names are the client's. Without metadata the token endpoint would be a guess, so
// there's nothing to trust with a secret. A server that moved to another authorization server fails to sign in rather
// than registering a client by DCR.
func (h *Handler) agentClient(d *discovery) (*Client, error) {
	if h.agentID == "" || h.agent == nil {
		if h.use == plugin.RegistrationHostClient {
			return nil, refuse("this agent holds no client for this server's provider")
		}
		return nil, refuse("this agent holds no client for this server")
	}
	if d.Metadata == nil || !sameIssuer(d.Metadata.Issuer, h.agent.Issuer) || !sameIssuer(d.AuthorizationServer, h.agent.Issuer) {
		return nil, refuse("the server's authorization server isn't the one this agent's client is registered with")
	}
	return &Client{ID: h.agentID, Secret: h.agent.Secret, TokenAuth: h.agent.TokenAuth, Issuer: d.AuthorizationServer}, nil
}

// discover finds the server's protected resource metadata (RFC 9728) and its authorization server's (RFC 8414), as
// the MCP specification says to look for them.
func (h *Handler) discover(ctx context.Context, challenges []oauthex.Challenge, server string) (*discovery, error) {
	d := &discovery{}
	for _, at := range resourceMetadataURLs(param(challenges, "resource_metadata"), server) {
		prm, err := oauthex.GetProtectedResourceMetadata(ctx, at.url, at.resource, h.http)
		if err != nil || prm == nil {
			continue
		}
		if len(prm.AuthorizationServers) == 0 {
			return nil, errors.New("oauth: the server's resource metadata names no authorization server")
		}
		d.AuthorizationServer, d.Resource, d.Scopes = prm.AuthorizationServers[0], prm.Resource, prm.ScopesSupported
		break
	}
	if d.AuthorizationServer == "" {
		// The MCP specification of 2025-03-26: the server's origin is its authorization server.
		u, err := url.Parse(server)
		if err != nil {
			return nil, fmt.Errorf("oauth: the server's URL: %w", err)
		}
		d.AuthorizationServer, d.Resource = (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(), server
	}
	m, err := auth.GetAuthServerMetadata(ctx, d.AuthorizationServer, h.http)
	if err != nil {
		return nil, fmt.Errorf("oauth: the authorization server's metadata: %w", err)
	}
	d.Metadata = m
	return d, nil
}

type resourceMetadataURL struct{ url, resource string }

// resourceMetadataURLs is where to look for a server's protected resource metadata: where its challenge says, at its
// endpoint's path, and at its root.
func resourceMetadataURLs(fromChallenge, server string) []resourceMetadataURL {
	var out []resourceMetadataURL
	if fromChallenge != "" {
		out = append(out, resourceMetadataURL{fromChallenge, server})
	}
	u, err := url.Parse(server)
	if err != nil {
		return out
	}
	at := *u
	at.RawQuery, at.Fragment = "", ""
	at.Path = "/.well-known/oauth-protected-resource/" + strings.TrimLeft(u.Path, "/")
	out = append(out, resourceMetadataURL{at.String(), server})
	at.Path = "/.well-known/oauth-protected-resource"
	root := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	return append(out, resourceMetadataURL{at.String(), root})
}

// param is a parameter of the Bearer challenge.
func param(challenges []oauthex.Challenge, name string) string {
	for _, c := range challenges {
		if c.Scheme == "bearer" && c.Params[name] != "" {
			return c.Params[name]
		}
	}
	return ""
}

// sameIssuer compares authorization server URLs with or without a trailing slash.
func sameIssuer(a, b string) bool {
	return strings.TrimRight(a, "/") == strings.TrimRight(b, "/")
}
