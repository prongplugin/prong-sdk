package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// TokenError is a token endpoint's refusal. Reconnect says the code or refresh token is no good any more, so the
// user signs in again (report the install as reconnect); otherwise it may be worth trying again later.
type TokenError struct {
	// Code is the OAuth error the endpoint gave, or http_ and its status where it gave none that's well formed.
	Code string
	// Description is this package's own, never the endpoint's, whose answer can hold a credential.
	Description string
	Status      int
	Reconnect   bool
}

func (e *TokenError) Error() string {
	if e.Description != "" {
		return "oauth: " + e.Code + ": " + e.Description
	}
	return "oauth: " + e.Code
}

// The errors that mean the grant is gone: RFC 6749's, and what GitHub and Slack say instead.
var goneGrants = []string{"invalid_grant", "bad_verification_code", "bad_refresh_token", "invalid_code",
	"invalid_refresh_token", "token_revoked", "token_expired"}

// wellFormed says code is an OAuth error code, not some other part of an answer.
func wellFormed(code string) bool { return errorCode.MatchString(code) }

var errorCode = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// tokenAnswer is a token endpoint's answer, as the provider put it.
type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	Scope        *string
	IDToken      string `json:"id_token"`
	ExpiresIn    int64
}

// tokenRequest posts a form to a token endpoint and gives the token it answered with, or its refusal as a *TokenError.
func tokenRequest(ctx context.Context, hc *http.Client, endpoint string, header http.Header, form url.Values) (*tokenAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noRedirects := *hc
	// Never follow a redirect: it would carry the secret somewhere else.
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := noRedirects.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if json.Unmarshal(text, &body) != nil {
		// GitHub answers form-encoded to a request that doesn't ask for JSON.
		body = map[string]any{}
		if q, err := url.ParseQuery(string(text)); err == nil {
			for k := range q {
				body[k] = q.Get(k)
			}
		}
	}
	// GitHub sends its errors with 200, and Slack says {"ok": false, "error": ...}.
	code, _ := body["error"].(string)
	failed := res.StatusCode < 200 || res.StatusCode > 299
	if failed || code != "" || body["ok"] == false {
		switch {
		case wellFormed(code):
		case failed:
			code = fmt.Sprintf("http_%d", res.StatusCode)
		default:
			code = "unknown_error"
		}
		return nil, &TokenError{Code: code, Status: res.StatusCode, Reconnect: slices.Contains(goneGrants, code)}
	}
	// Slack's oauth.v2.access puts the bot's token at the top and the user's under authed_user; its oauth.v2.user.access
	// puts the user's at the top. The user's is the one an install signs in with.
	t := body
	if user, ok := body["authed_user"].(map[string]any); ok {
		if s, ok := user["access_token"].(string); ok && s != "" {
			t = user
		}
	}
	a := &tokenAnswer{}
	a.AccessToken, _ = t["access_token"].(string)
	if a.AccessToken == "" {
		return nil, &TokenError{Code: "no_access_token", Description: "the token endpoint answered without an access token",
			Status: res.StatusCode}
	}
	a.TokenType, _ = t["token_type"].(string)
	a.RefreshToken, _ = t["refresh_token"].(string)
	a.IDToken, _ = t["id_token"].(string)
	if s, ok := t["scope"].(string); ok {
		a.Scope = &s
	}
	switch n := t["expires_in"].(type) {
	case float64:
		a.ExpiresIn = int64(n)
	case string:
		_, _ = fmt.Sscan(n, &a.ExpiresIn)
	}
	return a, nil
}

// clientAuth is how to send a client's secret to the token endpoint: as the client is registered to, if the endpoint
// takes that, else Basic where it's taken or nothing is said (RFC 6749's default), else in the body.
func clientAuth(supported []string, registered string) string {
	if (registered == "client_secret_basic" || registered == "client_secret_post") &&
		(len(supported) == 0 || slices.Contains(supported, registered)) {
		return registered
	}
	if len(supported) == 0 || slices.Contains(supported, "client_secret_basic") {
		return "client_secret_basic"
	}
	return "client_secret_post"
}

// basicAuth is RFC 6749's client_secret_basic: each of the ID and secret form-encoded, then joined and Base64'd, so
// reserved characters arrive as the provider registered them.
func basicAuth(clientID, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(secret)))
}

// authenticate sends a client to the token endpoint.
func authenticate(c *Client, supported []string, header http.Header, form url.Values) {
	if c.Secret == "" {
		form.Set("client_id", c.ID)
		return
	}
	if clientAuth(supported, c.TokenAuth) == "client_secret_basic" {
		header.Set("Authorization", basicAuth(c.ID, c.Secret))
		return
	}
	form.Set("client_id", c.ID)
	form.Set("client_secret", c.Secret)
}
