package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prongplugin/prong-sdk/go/oauth"
	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/plugin"
)

const (
	serverURL = "https://mcp.example/mcp"
	document  = "https://agent.example/oauth/client.json"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// authorizationServer is an MCP server's authorization server, answering in process.
type authorizationServer struct {
	cimd   bool
	issuer string

	mu            sync.Mutex
	registrations int
	refreshes     int
	challenge     string
	refreshToken  string
	// forms are the token endpoint's requests, and auths their Authorization headers.
	forms []url.Values
	auths []string
	// revoked are the revocation endpoint's requests, with their Authorization headers.
	revoked     []url.Values
	revokeAuths []string
	// refreshing holds refreshes until it's closed.
	refreshing chan struct{}
}

func (as *authorizationServer) client() *http.Client {
	return &http.Client{Transport: roundTrip(as.serve)}
}

func reply(status int, body any) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(b)))}
}

func (as *authorizationServer) serve(r *http.Request) (*http.Response, error) {
	issuer := as.issuer
	if issuer == "" {
		issuer = "https://as.example"
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"):
		return reply(200, map[string]any{"resource": serverURL, "authorization_servers": []string{"https://as.example"},
			"scopes_supported": []string{"read", "write"}}), nil
	case r.URL.Path == "/.well-known/oauth-authorization-server":
		//nolint:gosec // G101: OAuth endpoints' URLs, no credential
		return reply(200, map[string]any{"issuer": issuer, "authorization_endpoint": "https://as.example/authorize",
			"token_endpoint": "https://as.example/token", "registration_endpoint": "https://as.example/register",
			"revocation_endpoint":      "https://as.example/revoke",
			"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic"},
			"client_id_metadata_document_supported": as.cimd}), nil
	case r.URL.Path == "/revoke":
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		as.mu.Lock()
		defer as.mu.Unlock()
		as.revoked = append(as.revoked, form)
		as.revokeAuths = append(as.revokeAuths, r.Header.Get("Authorization"))
		return reply(200, map[string]any{}), nil
	case r.URL.Path == "/register":
		as.mu.Lock()
		as.registrations++
		n := as.registrations
		as.mu.Unlock()
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		m["client_id"] = "registered-" + strconv.Itoa(n)
		return reply(201, m), nil
	case r.URL.Path == "/token":
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		as.mu.Lock()
		as.forms = append(as.forms, form)
		as.auths = append(as.auths, r.Header.Get("Authorization"))
		refreshing := as.refreshing
		as.mu.Unlock()
		if form.Get("grant_type") == "refresh_token" {
			if refreshing != nil {
				<-refreshing
			}
			as.mu.Lock()
			defer as.mu.Unlock()
			if form.Get("refresh_token") != as.refreshToken {
				return reply(400, map[string]any{"error": "invalid_grant"}), nil
			}
			as.refreshes++
		} else {
			sum := sha256.Sum256([]byte(form.Get("code_verifier")))
			as.mu.Lock()
			defer as.mu.Unlock()
			if base64.RawURLEncoding.EncodeToString(sum[:]) != as.challenge {
				return reply(400, map[string]any{"error": "invalid_grant"}), nil
			}
		}
		as.refreshToken = "refresh-" + strconv.Itoa(as.refreshes)
		answer := map[string]any{"access_token": "access-" + strconv.Itoa(as.refreshes), "refresh_token": as.refreshToken,
			"token_type": "Bearer", "expires_in": 3600}
		if form.Get("grant_type") != "refresh_token" {
			answer["scope"] = "read"
		}
		return reply(200, answer), nil
	}
	return reply(404, map[string]any{}), nil
}

// signIn does what the transport does when the server answers 401: Authorize, which sends the user and, as a
// command-line agent's Redirect does, comes back with the code.
func signIn(t *testing.T, as *authorizationServer, store oauth.Store, install string, signIn *plan.SignIn, opts ...func(*oauth.Options)) (*oauth.Handler, *url.URL, error) {
	t.Helper()
	var sent *url.URL
	o := oauth.Options{Store: store, Install: install, SignIn: signIn, RedirectURL: "http://127.0.0.1:8765/callback",
		ClientMetadataURL: document, HTTPClient: as.client(),
		Redirect: func(_ context.Context, a oauth.Authorization) (*oauth.Callback, error) {
			sent, _ = url.Parse(a.URL)
			as.mu.Lock()
			as.challenge = sent.Query().Get("code_challenge")
			as.mu.Unlock()
			return &oauth.Callback{Code: "code", State: a.State}, nil
		}}
	for _, f := range opts {
		f(&o)
	}
	h, err := oauth.NewHandler(o)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, serverURL, nil)
	res := &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody, Header: http.Header{"Www-Authenticate": {
		`Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"`}}}
	return h, sent, h.Authorize(t.Context(), req, res)
}

func accessToken(t *testing.T, h *oauth.Handler) string {
	t.Helper()
	ts, err := h.TokenSource(t.Context())
	if err != nil || ts == nil {
		t.Fatalf("TokenSource = %v, %v", ts, err)
	}
	tok, err := ts.Token()
	if err != nil {
		t.Fatal(err)
	}
	return tok.AccessToken
}

func TestDCRRegistersOncePerAuthorizationServerAndAsksForThePlansScopesWithPKCE(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	for _, install := range []string{"first", "second"} {
		h, sent, err := signIn(t, as, store, install, &plan.SignIn{Use: plugin.RegistrationDCR, Scopes: []string{"read"}})
		if err != nil {
			t.Fatal(err)
		}
		q := sent.Query()
		if q.Get("client_id") != "registered-1" || q.Get("scope") != "read" || q.Get("code_challenge_method") != "S256" ||
			q.Get("resource") != serverURL {
			t.Errorf("sent the user to %s", sent)
		}
		if got := accessToken(t, h); got != "access-0" {
			t.Errorf("access token %q", got)
		}
	}
	if as.registrations != 1 {
		t.Errorf("%d registrations, want 1", as.registrations)
	}
}

func TestCIMD(t *testing.T) {
	taking := &authorizationServer{cimd: true}
	_, sent, err := signIn(t, taking, &oauth.MemoryStore{}, "install", &plan.SignIn{Use: plugin.RegistrationCIMD})
	if err != nil || sent.Query().Get("client_id") != document || taking.registrations != 0 {
		t.Errorf("CIMD where it's taken: %v, sent to %v, %d registrations", err, sent, taking.registrations)
	}
	refusing := &authorizationServer{}
	_, _, err = signIn(t, refusing, &oauth.MemoryStore{}, "install", &plan.SignIn{Use: plugin.RegistrationCIMD})
	var refused *oauth.SignInError
	if !errors.As(err, &refused) || refusing.registrations != 0 {
		t.Errorf("CIMD where it isn't taken: %v, %d registrations", err, refusing.registrations)
	}
	_, _, err = signIn(t, taking, &oauth.MemoryStore{}, "install", &plan.SignIn{Use: plugin.RegistrationCIMD},
		func(o *oauth.Options) { o.ClientMetadataURL = "" })
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "ClientMetadataURL") {
		t.Errorf("CIMD without a document: %v", err)
	}
}

// expireIn makes the install's access token expire in d.
func expireIn(t *testing.T, store oauth.Store, install, refreshToken string, d time.Duration) {
	t.Helper()
	b, _ := store.Get(t.Context(), install, "tokens")
	var tok map[string]any
	_ = json.Unmarshal(b, &tok)
	tok["expires_at"] = time.Now().Add(d)
	if refreshToken != "" {
		tok["refresh_token"] = refreshToken
	}
	b, _ = json.Marshal(tok)
	_ = store.Set(t.Context(), install, "tokens", b)
}

// signedIn is another handler for the install signIn signed in.
func signedIn(t *testing.T, as *authorizationServer, store oauth.Store, refreshBefore time.Duration) *oauth.Handler {
	t.Helper()
	h, err := oauth.NewHandler(oauth.Options{Store: store, Install: "install", SignIn: &plan.SignIn{Use: plugin.RegistrationDCR},
		RedirectURL: "http://127.0.0.1:8765/callback", HTTPClient: as.client(), RefreshBefore: refreshBefore,
		Redirect: func(context.Context, oauth.Authorization) (*oauth.Callback, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRefreshBeforeWidensTheWindow(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	h, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
	if err != nil {
		t.Fatal(err)
	}
	expireIn(t, store, "install", "", 5*time.Minute)
	if got := accessToken(t, h); got != "access-0" {
		t.Errorf("refreshed to %q five minutes before expiry by default", got)
	}
	if got := accessToken(t, signedIn(t, as, store, 10*time.Minute)); got != "access-1" {
		t.Errorf("access token %q with RefreshBefore 10m, want access-1", got)
	}
}

func TestConcurrentForcedRefreshesRefreshOnce(t *testing.T) {
	synctest.Test(t, testConcurrentForcedRefresh)
}

func testConcurrentForcedRefresh(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	first, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
	if err != nil {
		t.Fatal(err)
	}
	as.refreshing = make(chan struct{})
	got := make([]*oauth.Tokens, 2)
	var wg sync.WaitGroup
	for i, h := range []*oauth.Handler{first, signedIn(t, as, store, 0)} {
		wg.Go(func() {
			tok, err := h.Refresh(context.Background())
			if err != nil {
				t.Errorf("Refresh: %v", err)
			}
			got[i] = tok
		})
	}
	// One refresh waits at the token endpoint, the other for the install's lock.
	synctest.Wait()
	close(as.refreshing)
	wg.Wait()
	for _, tok := range got {
		if tok == nil || tok.AccessToken != "access-1" || tok.Scope == nil || *tok.Scope != "read" {
			t.Errorf("Refresh gave %+v, want access-1 with scope read", tok)
		}
	}
	if len(as.forms) != 2 {
		t.Errorf("%d token requests, want the sign-in's and one refresh", len(as.forms))
	}

	expireIn(t, store, "install", "revoked", time.Hour)
	var te *oauth.TokenError
	if tok, err := first.Refresh(t.Context()); tok != nil || !errors.As(err, &te) || !te.Reconnect {
		t.Errorf("Refresh with a revoked refresh token = %v, %v; want a reconnect TokenError", tok, err)
	}
	if b, _ := store.Get(t.Context(), "install", "tokens"); b != nil {
		t.Error("the tokens are still kept")
	}
}

func TestConcurrentRequestsRefreshOnceAndKeepTheRotatedTokenAndScope(t *testing.T) {
	synctest.Test(t, testConcurrentRefresh)
}

func testConcurrentRefresh(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	first, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
	if err != nil {
		t.Fatal(err)
	}
	second := signedIn(t, as, store, 0)
	expireIn(t, store, "install", "", time.Second)
	as.refreshing = make(chan struct{})
	got := make([]string, 2)
	var wg sync.WaitGroup
	for i, h := range []*oauth.Handler{first, second} {
		wg.Go(func() {
			if tok, err := h.Tokens(context.Background()); err != nil || tok == nil {
				t.Errorf("Tokens = %v, %v", tok, err)
			} else {
				got[i] = tok.AccessToken
			}
		})
	}
	// One refresh waits at the token endpoint, the other for the install's lock.
	synctest.Wait()
	close(as.refreshing)
	wg.Wait()
	if got[0] != "access-1" || got[1] != "access-1" || as.refreshes != 1 {
		t.Errorf("tokens %q after %d refreshes, want access-1 after 1", got, as.refreshes)
	}
	kept, _ := first.Tokens(t.Context())
	if kept == nil || kept.RefreshToken != "refresh-1" || kept.Scope == nil || *kept.Scope != "read" {
		t.Errorf("kept %+v, want refresh-1 with scope read", kept)
	}
	if last := as.forms[len(as.forms)-1]; last.Get("client_id") != "registered-1" {
		t.Errorf("refreshed with client %q", last.Get("client_id"))
	}
}

func TestRefreshRefusedForGoodDeletesTheTokens(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	h, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
	if err != nil {
		t.Fatal(err)
	}
	expireIn(t, store, "install", "revoked", time.Second)
	if ts, err := h.TokenSource(t.Context()); ts != nil || err != nil {
		t.Errorf("TokenSource = %v, %v; want none", ts, err)
	}
	if b, _ := store.Get(t.Context(), "install", "tokens"); b != nil {
		t.Error("the tokens are still kept")
	}
}

// A client the agent holds signs in with its secret only at its own issuer.
func TestAgentClientsSecretGoesOnlyToItsIssuer(t *testing.T) {
	registeredWith := "https://as.example"
	clients := func(id string) *oauth.AgentClient {
		if id != "agent-client" {
			return nil
		}
		return &oauth.AgentClient{Issuer: registeredWith, Secret: "s3cret", TokenAuth: "client_secret_basic"}
	}
	agentRegistered := &plan.SignIn{Use: plugin.RegistrationAgentRegistered, ClientID: "agent-client"}
	as := &authorizationServer{}
	_, sent, err := signIn(t, as, &oauth.MemoryStore{}, "install", agentRegistered, func(o *oauth.Options) { o.AgentClients = clients })
	if err != nil || sent.Query().Get("client_id") != "agent-client" || as.registrations != 0 {
		t.Fatalf("%v, sent to %v, %d registrations", err, sent, as.registrations)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("agent-client:s3cret")); as.auths[0] != want ||
		as.forms[0].Get("client_secret") != "" {
		t.Errorf("sent the client as %q, %v", as.auths[0], as.forms[0])
	}

	// The server moved to an authorization server the client isn't registered with.
	registeredWith = "https://old-as.example"
	moved := &authorizationServer{}
	_, _, err = signIn(t, moved, &oauth.MemoryStore{}, "install", agentRegistered, func(o *oauth.Options) { o.AgentClients = clients })
	var refused *oauth.SignInError
	if !errors.As(err, &refused) || len(moved.forms) != 0 || moved.registrations != 0 {
		t.Errorf("at another issuer: %v, %d token requests, %d registrations", err, len(moved.forms), moved.registrations)
	}
}

// A backend's Redirect hands the URL off; its redirect URL finishes the sign-in, for the state it was sent with only.
func TestSignInFinishedLater(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	var started oauth.Authorization
	h, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR}, func(o *oauth.Options) {
		o.Redirect = func(_ context.Context, a oauth.Authorization) (*oauth.Callback, error) {
			started = a
			u, _ := url.Parse(a.URL)
			as.challenge = u.Query().Get("code_challenge")
			return nil, nil
		}
	})
	if !errors.Is(err, oauth.ErrSignInStarted) {
		t.Fatalf("Authorize = %v, want ErrSignInStarted", err)
	}
	if err := h.Finish(t.Context(), oauth.Callback{Code: "code", State: "forged"}); err == nil {
		t.Error("finished with another state")
	}
	if err := h.Finish(t.Context(), oauth.Callback{Code: "code", State: started.State}); err != nil {
		t.Fatal(err)
	}
	if err := h.Finish(t.Context(), oauth.Callback{Code: "code", State: started.State}); err == nil {
		t.Error("finished twice with one state")
	}
	if got := accessToken(t, h); got != "access-0" {
		t.Errorf("access token %q", got)
	}
}

// A customer's client signs in only at the authorization server it's registered with, wherever the server points.
func TestCustomersClientSecretGoesOnlyToItsIssuer(t *testing.T) {
	customerRegistered := &plan.SignIn{Use: plugin.RegistrationCustomerRegistered}
	for _, tc := range []struct {
		issuer string
		ok     bool
	}{{"https://as.example", true}, {"https://customer-as.example", false}} {
		as := &authorizationServer{}
		store := &oauth.MemoryStore{}
		h, err := oauth.NewHandler(oauth.Options{Store: store, Install: "install", SignIn: customerRegistered,
			RedirectURL: "http://127.0.0.1:8765/callback", HTTPClient: as.client(),
			Redirect: func(context.Context, oauth.Authorization) (*oauth.Callback, error) { return nil, nil }})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.SetClient(t.Context(), oauth.Client{ID: "customer", Secret: "s3cret", Issuer: tc.issuer}); err != nil {
			t.Fatal(err)
		}
		_, _, err = signIn(t, as, store, "install", customerRegistered)
		var refused *oauth.SignInError
		if tc.ok && err != nil || !tc.ok && (!errors.As(err, &refused) || len(as.forms) != 0) {
			t.Errorf("registered with %s: %v, %d token requests", tc.issuer, err, len(as.forms))
		}
	}
}

func TestAdopt(t *testing.T) {
	as := &authorizationServer{refreshToken: "theirs"}
	store := &oauth.MemoryStore{}
	h := signedIn(t, as, store, 0)
	mine := oauth.Adoption{ServerURL: serverURL, Client: oauth.Client{ID: "before"},
		Tokens: oauth.Tokens{AccessToken: "old", RefreshToken: "theirs"}}
	mine.TokenEndpoint = "https://as.example/token"

	// A client and tokens go to no other endpoint than the one they were used at before.
	moved := mine
	moved.TokenEndpoint = "https://old.example/token"
	var refused *oauth.SignInError
	if took, err := h.Adopt(t.Context(), moved); took || !errors.As(err, &refused) {
		t.Errorf("another token endpoint's: %v, %v", took, err)
	}
	if took, err := h.Adopt(t.Context(), mine); !took || err != nil {
		t.Fatalf("Adopt = %v, %v", took, err)
	}
	if got := accessToken(t, h); got != "access-1" {
		t.Errorf("access token %q", got)
	}
	// Run again, it doesn't put back the refresh token since rotated.
	if took, err := h.Adopt(t.Context(), mine); took || err != nil {
		t.Errorf("again: %v, %v", took, err)
	}
	if got := accessToken(t, h); got != "access-1" {
		t.Errorf("access token after adopting again %q", got)
	}
	// A new sign-in comes back to a redirect URL the old client may not have, so it takes the plan's. The old one still
	// refreshes its own tokens if the user abandons that, until they finish one.
	dcr := &plan.SignIn{Use: plugin.RegistrationDCR}
	abandon := func(o *oauth.Options) {
		o.Redirect = func(context.Context, oauth.Authorization) (*oauth.Callback, error) { return nil, nil }
	}
	if _, _, err := signIn(t, as, store, "install", dcr, abandon); !errors.Is(err, oauth.ErrSignInStarted) {
		t.Fatal(err)
	}
	if _, err := h.Refresh(t.Context()); err != nil {
		t.Errorf("after an abandoned sign-in: %v", err)
	}
	h, _, err := signIn(t, as, store, "install", dcr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Refresh(t.Context()); err != nil {
		t.Error(err)
	}
	var clients []string
	for _, f := range as.forms {
		clients = append(clients, f.Get("client_id"))
	}
	if want := []string{"before", "before", "registered-1", "registered-1"}; !slices.Equal(clients, want) {
		t.Errorf("the token endpoint saw clients %q, want %q", clients, want)
	}

	// Tokens another client was given can't be refreshed with the agent's own.
	held, err := oauth.NewHandler(oauth.Options{Store: store, Install: "held", RedirectURL: "https://agent.example/callback",
		SignIn:       &plan.SignIn{Use: plugin.RegistrationAgentRegistered, ClientID: "mine"},
		AgentClients: func(string) *oauth.AgentClient { return &oauth.AgentClient{Issuer: "https://as.example"} },
		Redirect:     func(context.Context, oauth.Authorization) (*oauth.Callback, error) { return nil, nil },
		HTTPClient:   as.client()})
	if err != nil {
		t.Fatal(err)
	}
	if took, err := held.Adopt(t.Context(), mine); took || !errors.As(err, &refused) {
		t.Errorf("another client's tokens: %v, %v", took, err)
	}
}
