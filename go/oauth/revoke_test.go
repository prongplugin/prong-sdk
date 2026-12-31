package oauth_test

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/prongplugin/prong-sdk/go/oauth"
	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/plugin"
	"github.com/prongplugin/prong-sdk/go/reports"
)

// RevokeTokens revokes the grant at the authorization server that issued it, sending the client's secret only to the
// one it's registered with.
func TestRevokeTokensRevokesTheGrantWhereItWasIssuedAndNowhereElse(t *testing.T) {
	clients := func(string) *oauth.AgentClient {
		return &oauth.AgentClient{Issuer: "https://as.example", Secret: "s3cret", TokenAuth: "client_secret_basic"}
	}
	agentRegistered := &plan.SignIn{Use: plugin.RegistrationAgentRegistered, ClientID: "agent-client"}
	as := &authorizationServer{}
	store := &oauth.MemoryStore{}
	if _, _, err := signIn(t, as, store, "install", agentRegistered, func(o *oauth.Options) { o.AgentClients = clients }); err != nil {
		t.Fatal(err)
	}
	revoke := oauth.RevokeOptions{Store: store, Install: "install", SignIn: agentRegistered, AgentClients: clients,
		HTTPClient: as.client()}
	if got, err := oauth.RevokeTokens(t.Context(), revoke); got != reports.OutcomeRemoved || err != nil {
		t.Fatalf("RevokeTokens = %q, %v", got, err)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("agent-client:s3cret")); len(as.revoked) != 1 ||
		as.revokeAuths[0] != want || as.revoked[0].Get("token") != "refresh-0" ||
		as.revoked[0].Get("token_type_hint") != "refresh_token" || as.revoked[0].Get("client_secret") != "" {
		t.Errorf("revoked %v with %q", as.revoked, as.revokeAuths)
	}

	for _, tc := range []struct {
		name   string
		change func(d, metadata map[string]any)
		want   reports.OutcomeKind
	}{
		{"loopback over http", func(_, m map[string]any) { m["revocation_endpoint"] = "http://127.0.0.1:9/revoke" }, reports.OutcomeRemoved},
		{"http elsewhere", func(_, m map[string]any) { m["revocation_endpoint"] = "http://as.example/revoke" }, reports.OutcomeForgotten},
		// Where a sign-in started: the tokens aren't its to revoke.
		{"moved to another authorization server", func(d, _ map[string]any) { d["authorizationServer"] = "https://elsewhere.example" }, reports.OutcomeForgotten},
	} {
		b, _ := store.Get(t.Context(), "install", "discovery")
		var d map[string]any
		_ = json.Unmarshal(b, &d)
		tc.change(d, d["metadata"].(map[string]any))
		b, _ = json.Marshal(d)
		_ = store.Set(t.Context(), "install", "discovery", b)
		as.revoked = nil
		got, err := oauth.RevokeTokens(t.Context(), revoke)
		if got != tc.want || err != nil || (len(as.revoked) == 1) != (tc.want == reports.OutcomeRemoved) {
			t.Errorf("%s: %q, %v, revoked %v", tc.name, got, err, as.revoked)
		}
	}

	// A DCR client's secret, registered at one authorization server, isn't sent to another that issued the tokens.
	dcr := &plan.SignIn{Use: plugin.RegistrationDCR}
	as, store = &authorizationServer{}, &oauth.MemoryStore{}
	if _, _, err := signIn(t, as, store, "install", dcr); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(oauth.Client{ID: "registered-1", Secret: "dcr-secret", Issuer: "https://old-as.example"}) //nolint:gosec // G117: a test's made-up secret
	_ = store.Set(t.Context(), "install", "client", b)
	got, err := oauth.RevokeTokens(t.Context(), oauth.RevokeOptions{Store: store, Install: "install", SignIn: dcr,
		HTTPClient: as.client()})
	if got != reports.OutcomeRemoved || err != nil || len(as.revoked) != 1 || as.revokeAuths[0] != "" ||
		as.revoked[0].Get("client_id") != "registered-1" || as.revoked[0].Get("client_secret") != "" {
		t.Errorf("%q, %v: revoked %v with %q", got, err, as.revoked, as.revokeAuths)
	}

	if got, err := oauth.RevokeTokens(t.Context(), oauth.RevokeOptions{Store: &oauth.MemoryStore{}, Install: "none"}); got != reports.OutcomeRemoved || err != nil {
		t.Errorf("without tokens: %q, %v", got, err)
	}
}
