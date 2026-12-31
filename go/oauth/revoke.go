package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/plugin"
	"github.com/prongplugin/prong-sdk/go/reports"
)

// RevokeOptions say whose tokens RevokeTokens revokes, and the client they were issued to, as Options do for
// NewHandler.
type RevokeOptions struct {
	Store   Store
	Install string
	SignIn  *plan.SignIn
	// AgentClients and HostClients find the client your agent holds for an agentRegistered or hostClient sign-in.
	AgentClients func(clientID string) *AgentClient
	HostClients  func(c plan.HostClient) (clientID string, client *AgentClient)
	// HTTPClient sends the revocation. http.DefaultClient unless given.
	HTTPClient *http.Client
}

// RevokeTokens revokes an install's grant at the authorization server that issued its tokens (RFC 7009), for an
// uninstall, and says which outcome to report for it: removed when the authorization server revoked it or there was
// none, forgotten when it offers no revocation endpoint, or not an https one, or didn't say it had. The client's secret
// is sent only to the authorization server it's registered with. It leaves the store as it was: drop the install's
// sign-in after it. It takes the store's lock for the install, so that it isn't revoking a token a refresh is replacing:
// don't call it holding that. It fails only when the store does.
//
//	outcome, err := oauth.RevokeTokens(ctx, oauth.RevokeOptions{Store: store, Install: userID + ":" + server,
//		SignIn: &p.Servers[server].SignIn})
func RevokeTokens(ctx context.Context, o RevokeOptions) (reports.OutcomeKind, error) {
	if o.Store == nil || o.Install == "" {
		return "", errors.New("oauth: Store and Install are required")
	}
	var outcome reports.OutcomeKind
	err := o.Store.Lock(ctx, o.Install, func(ctx context.Context) (err error) {
		outcome, err = revokeTokens(ctx, o)
		return err
	})
	return outcome, err
}

func revokeTokens(ctx context.Context, o RevokeOptions) (reports.OutcomeKind, error) {
	get := func(key string, v any) (bool, error) {
		b, err := o.Store.Get(ctx, o.Install, key)
		if err != nil || b == nil {
			return false, err
		}
		if err := json.Unmarshal(b, v); err != nil {
			return false, fmt.Errorf("oauth: the store's %s: %w", key, err)
		}
		return true, nil
	}
	var t Tokens
	if ok, err := get(keyTokens, &t); err != nil || !ok {
		return reports.OutcomeRemoved, err
	}
	var d discovery
	if _, err := get(keyDiscovery, &d); err != nil {
		return "", err
	}
	at := d.AuthorizationServer
	if at == "" || d.Metadata == nil || !secure(d.Metadata.RevocationEndpoint) || t.Issuer != "" && !sameIssuer(t.Issuer, at) {
		return reports.OutcomeForgotten, nil
	}
	var id string
	var client *AgentClient
	switch {
	case o.SignIn != nil && o.SignIn.Use == plugin.RegistrationAgentRegistered:
		id = o.SignIn.ClientID
		if id != "" && o.AgentClients != nil {
			client = o.AgentClients(id)
		}
	case o.SignIn != nil && o.SignIn.Use == plugin.RegistrationHostClient:
		if o.SignIn.HostClient != nil && o.HostClients != nil {
			id, client = o.HostClients(*o.SignIn.HostClient)
		}
	default:
		var saved Client
		ok := t.Client != nil
		if ok {
			saved = *t.Client
		} else {
			var err error
			if ok, err = get(keyClient, &saved); err != nil {
				return "", err
			}
		}
		if ok {
			id, client = saved.ID, &AgentClient{Issuer: saved.Issuer, Secret: saved.Secret, TokenAuth: saved.TokenAuth}
		}
	}
	if id == "" {
		return reports.OutcomeForgotten, nil
	}
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	form := url.Values{}
	revocationCredentials(&d, id, client, header, form)
	// Revoking the refresh token ends the whole grant, its access tokens too.
	if t.RefreshToken != "" {
		form.Set("token", t.RefreshToken)
		form.Set("token_type_hint", "refresh_token")
	} else {
		form.Set("token", t.AccessToken)
		form.Set("token_type_hint", "access_token")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.Metadata.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return reports.OutcomeForgotten, nil
	}
	req.Header = header
	hc := http.DefaultClient
	if o.HTTPClient != nil {
		hc = o.HTTPClient
	}
	// A redirect would take the token, and maybe the secret, somewhere the metadata didn't name.
	noRedirects := *hc
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := noRedirects.Do(req)
	if err != nil {
		return reports.OutcomeForgotten, nil
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return reports.OutcomeRemoved, nil
	}
	return reports.OutcomeForgotten, nil
}

// secure says an endpoint can be sent a token or a secret: it's https, or on this machine. The MCP SDK holds the
// authorization server's other endpoints to the same as it reads its metadata.
func secure(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		return err == nil && u.Scheme == "https"
	}
	ip := net.ParseIP(u.Hostname())
	return strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()
}

// revocationCredentials sends a client to the revocation endpoint: its secret only where both the URL discovery found
// the authorization server at and the issuer its metadata names are the client's.
func revocationCredentials(d *discovery, id string, c *AgentClient, header http.Header, form url.Values) {
	m := d.Metadata
	if c == nil || c.Secret == "" || m == nil || !sameIssuer(m.Issuer, c.Issuer) || !sameIssuer(d.AuthorizationServer, c.Issuer) {
		form.Set("client_id", id)
		return
	}
	supported := m.RevocationEndpointAuthMethodsSupported
	if supported == nil {
		supported = m.TokenEndpointAuthMethodsSupported
	}
	authenticate(&Client{ID: id, Secret: c.Secret, TokenAuth: c.TokenAuth}, supported, header, form)
}
