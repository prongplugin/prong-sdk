package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/prongplugin/prong-sdk/go/reports"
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
	// answers replace what a path answers.
	answers map[string]func() *http.Response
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
	if answer := as.answers[r.URL.Path]; answer != nil {
		return answer(), nil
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

// A server names whatever authorization server it likes, so a client shared between installs would let one plugin's
// server be given tokens on the strength of another's sign-in.
func TestEachInstallRegistersItsOwnClientAndAsksForThePlansScopesWithPKCE(t *testing.T) {
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	for _, tc := range []struct{ install, client string }{{"first", "registered-1"}, {"second", "registered-2"}, {"first", "registered-1"}} {
		h, sent, err := signIn(t, as, store, tc.install, &plan.SignIn{Use: plugin.RegistrationDCR, Scopes: []string{"read"}})
		if err != nil {
			t.Fatal(err)
		}
		q := sent.Query()
		if q.Get("client_id") != tc.client || q.Get("scope") != "read" || q.Get("code_challenge_method") != "S256" ||
			q.Get("resource") != serverURL {
			t.Errorf("%s: sent the user to %s", tc.install, sent)
		}
		if got := accessToken(t, h); got != "access-0" {
			t.Errorf("access token %q", got)
		}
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
	return signedInAs(t, as, store, &plan.SignIn{Use: plugin.RegistrationDCR}, func(o *oauth.Options) { o.RefreshBefore = refreshBefore })
}

func signedInAs(t *testing.T, as *authorizationServer, store oauth.Store, signIn *plan.SignIn, opts ...func(*oauth.Options)) *oauth.Handler {
	t.Helper()
	o := oauth.Options{Store: store, Install: "install", SignIn: signIn, RedirectURL: "http://127.0.0.1:8765/callback",
		HTTPClient: as.client(),
		Redirect:   func(context.Context, oauth.Authorization) (*oauth.Callback, error) { return nil, nil }}
	for _, f := range opts {
		f(&o)
	}
	h, err := oauth.NewHandler(o)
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
	if ok, err := h.SignedIn(t.Context()); ok || err != nil {
		t.Errorf("SignedIn = %v, %v before the user came back", ok, err)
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
	if ok, err := h.SignedIn(t.Context()); !ok || err != nil {
		t.Errorf("SignedIn = %v, %v once they had", ok, err)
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

// Without metadata, the authorization server's issuer is where discovery found it.
func TestIssMustBeTheAuthorizationServersWhereItsThere(t *testing.T) {
	for _, tc := range []struct {
		name, iss  string
		noMetadata bool
		ok         bool
	}{
		{"another's", "https://elsewhere.example", false, false},
		{"another's, without metadata", "https://elsewhere.example", true, false},
		{"its own, without metadata", "https://as.example/", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := &authorizationServer{}
			if tc.noMetadata {
				as.answers = map[string]func() *http.Response{
					"/.well-known/oauth-authorization-server": func() *http.Response { return reply(404, nil) }}
			}
			_, _, err := signIn(t, as, &oauth.MemoryStore{}, "install", &plan.SignIn{Use: plugin.RegistrationDCR}, func(o *oauth.Options) {
				redirect := o.Redirect
				o.Redirect = func(ctx context.Context, a oauth.Authorization) (*oauth.Callback, error) {
					cb, err := redirect(ctx, a)
					cb.Iss = tc.iss
					return cb, err
				}
			})
			if (err == nil) != tc.ok || (len(as.forms) == 1) != tc.ok {
				t.Errorf("%v, %d token requests", err, len(as.forms))
			}
		})
	}
}

// Finish and RevokeTokens wait for a refresh that's running: it would otherwise replace a new sign-in's tokens with the
// old one's, or leave the ones it gets unrevoked.
func TestFinishAndRevokeWaitForARefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dcr := &plan.SignIn{Use: plugin.RegistrationDCR}
		as, store := &authorizationServer{}, &oauth.MemoryStore{}
		h, _, err := signIn(t, as, store, "install", dcr)
		if err != nil {
			t.Fatal(err)
		}
		refresh := func(meanwhile func()) {
			t.Helper()
			as.refreshing = make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				if _, err := h.Refresh(context.Background()); err != nil {
					t.Error(err)
				}
			})
			synctest.Wait()
			sent := len(as.forms) + len(as.revoked)
			wg.Go(meanwhile)
			synctest.Wait()
			if len(as.forms)+len(as.revoked) != sent {
				t.Errorf("sent %v and %v during a refresh", as.forms, as.revoked)
			}
			close(as.refreshing)
			wg.Wait()
		}
		var started oauth.Authorization
		if _, _, err := signIn(t, as, store, "install", dcr, func(o *oauth.Options) {
			redirect := o.Redirect
			o.Redirect = func(ctx context.Context, a oauth.Authorization) (*oauth.Callback, error) {
				started = a
				_, _ = redirect(ctx, a)
				// The user has all day: the lock is free meanwhile.
				return nil, store.Lock(ctx, "install", func(context.Context) error { return nil })
			}
		}); !errors.Is(err, oauth.ErrSignInStarted) {
			t.Fatal(err)
		}
		refresh(func() {
			if err := h.Finish(context.Background(), oauth.Callback{Code: "code", State: started.State}); err != nil {
				t.Error(err)
			}
		})
		refresh(func() {
			got, err := oauth.RevokeTokens(context.Background(), oauth.RevokeOptions{Store: store, Install: "install", SignIn: dcr, HTTPClient: as.client()})
			if got != reports.OutcomeRemoved || err != nil {
				t.Errorf("RevokeTokens = %q, %v", got, err)
			}
		})
	})
}

// What an authorization server answers can hold a client's secret or a token, and errors end up in logs.
func TestErrorsQuoteNoAnswer(t *testing.T) {
	for _, tc := range []struct {
		path   string
		status int
		body   string
		want   string
	}{
		{"/register", 500, `{"client_secret":"s3cret"}`, "HTTP 500"},
		{"/register", 201, `{"client_id":"c","client_secret":"s3cret"`, "HTTP 201"},
		{"/register", 400, `{"error":"invalid_redirect_uri","error_description":"s3cret"}`, "invalid_redirect_uri (HTTP 400)"},
		{"/register", 400, `{"error":"no s3cret for you"}`, "HTTP 400"},
		{"/token", 502, `<p>s3cret</p>`, "http_502"},
		{"/token", 400, `{"error":"invalid_request","error_description":"s3cret"}`, "invalid_request"},
		{"/token", 400, `{"error":"no s3cret for you"}`, "http_400"},
	} {
		as := &authorizationServer{answers: map[string]func() *http.Response{tc.path: func() *http.Response {
			return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}
		}}}
		_, _, err := signIn(t, as, &oauth.MemoryStore{}, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s answering %d %s: %v, want %s", tc.path, tc.status, tc.body, err, tc.want)
		}
		for ; err != nil; err = errors.Unwrap(err) {
			if strings.Contains(fmt.Sprintf("%+v %#v", err, err), "s3cret") {
				t.Errorf("%s answering %d %s: %#v quotes it", tc.path, tc.status, tc.body, err)
			}
		}
	}
}

// An authorization server that's down hasn't ended the sign-in: the user isn't asked to sign in again.
func TestTokensSaysWhyAnExpiredTokenCouldntBeRefreshed(t *testing.T) {
	as, store := &authorizationServer{}, &oauth.MemoryStore{}
	h, _, err := signIn(t, as, store, "install", &plan.SignIn{Use: plugin.RegistrationDCR})
	if err != nil {
		t.Fatal(err)
	}
	as.answers = map[string]func() *http.Response{"/token": func() *http.Response { return reply(503, nil) }}
	expireIn(t, store, "install", "", 30*time.Second)
	if got := accessToken(t, h); got != "access-0" {
		t.Errorf("access token %q while it's still good", got)
	}
	expireIn(t, store, "install", "", -time.Second)
	ts, err := h.TokenSource(t.Context())
	var te *oauth.TokenError
	if ts != nil || !errors.As(err, &te) || te.Status != 503 || te.Reconnect {
		t.Errorf("TokenSource = %v, %v; want the 503", ts, err)
	}
	as.answers = nil
	if got := accessToken(t, h); got != "access-1" {
		t.Errorf("access token %q once it's back", got)
	}
}

// transactional is a store whose lock is a transaction: what fn wrote is lost when it fails.
type transactional struct{ *oauth.MemoryStore }

func (s transactional) Lock(ctx context.Context, install string, fn func(context.Context) error) error {
	return s.MemoryStore.Lock(ctx, install, func(ctx context.Context) error {
		kept := map[string][]byte{}
		for _, k := range []string{"client", "tokens", "verifier", "state", "discovery"} {
			kept[k], _ = s.Get(ctx, install, k)
		}
		err := fn(ctx)
		if err != nil {
			for k, v := range kept {
				_ = s.Set(ctx, install, k, v)
			}
		}
		return err
	})
}

// A client the authorization server has deleted is registered again at the next sign-in, unless it was supplied.
func TestARefusedClientIsForgottenUnlessItWasSupplied(t *testing.T) {
	theirs := &oauth.Client{ID: "theirs", Secret: "s3cret", Issuer: "https://as.example"}
	for _, tc := range []struct {
		name   string
		use    plugin.Registration
		client *oauth.Client
		want   string
	}{
		{"registered", plugin.RegistrationDCR, nil, "registered-2"},
		{"the customer's", plugin.RegistrationCustomerRegistered, theirs, "theirs"},
		{"set by the agent", plugin.RegistrationDCR, theirs, "theirs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as, store, si := &authorizationServer{}, transactional{&oauth.MemoryStore{}}, &plan.SignIn{Use: tc.use}
			if tc.client != nil {
				if err := signedIn(t, as, store, 0).SetClient(t.Context(), *tc.client); err != nil {
					t.Fatal(err)
				}
			}
			if tc.use == plugin.RegistrationCustomerRegistered {
				// As one saved before clients were marked as supplied.
				raw := `{"client_id": "theirs", "client_secret": "s3cret", "issuer": "https://as.example"}`
				if err := store.Set(t.Context(), "install", "client", []byte(raw)); err != nil {
					t.Fatal(err)
				}
			}
			gone := map[string]func() *http.Response{"/token": func() *http.Response { return reply(401, map[string]any{"error": "invalid_client"}) }}
			again := func(when string) {
				t.Helper()
				as.answers = nil
				_, sent, err := signIn(t, as, store, "install", si)
				if err != nil || sent.Query().Get("client_id") != tc.want {
					t.Errorf("after a refusal at %s: %v, sent to %v, want client %s", when, err, sent, tc.want)
				}
			}
			as.answers = gone
			if _, _, err := signIn(t, as, store, "install", si); err == nil {
				t.Fatal("signed in with a refused client")
			}
			again("the token exchange")

			as.answers = gone
			_, err := signedInAs(t, as, store, si).Refresh(t.Context())
			var te *oauth.TokenError
			if !errors.As(err, &te) || te.Reconnect != (tc.client == nil) {
				t.Errorf("Refresh = %v, want a reconnect only for a client that can be registered again", err)
			}
			if tc.client == nil {
				tc.want = "registered-3"
			}
			again("a refresh")
		})
	}
}
