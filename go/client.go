// Package prong is a client for Prong's API (https://prong.com/docs), its directory of agent plugins, for agent
// developers' agents. Every call is a POST of a JSON object to <base URL>/<group>.<Method> with an embedder key as the
// bearer token.
//
// This package holds the client, its errors and the checks on Prong's signatures. The method groups are packages of
// their own (plugins, reports, setups, servers, embed, agents), each with a function per method:
//
//	c, err := prong.NewClient(os.Getenv("PRONG_KEY"), nil)
//	found, err := plugins.Search(ctx, c, &plugins.SearchRequest{Query: "github"})
//
// The packages beside this one are written by go/common/cmd/rpcgen from Prong's Go declarations, but for outbox,
// telemetry and oauth, which are written by hand.
package prong

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is where Prong serves its API, unless a client is given another.
const DefaultBaseURL = "https://prong.com/v1/"

// Origin is who a failure is down to: the request (OriginClient), or the server (OriginServer), whose message is
// always generic.
type Origin string

// The origins.
const (
	OriginClient Origin = "client"
	OriginServer Origin = "server"
)

// Error is a failed call, as the server's error envelope describes it. Reason is what to act on.
type Error struct {
	Message string
	Origin  Origin
	Reason  Reason
	// Status is the HTTP status, 0 when Prong couldn't be reached.
	Status int
	// RetryAfter is how long Prong asked to wait before trying again, when it said.
	RetryAfter time.Duration

	err error
}

func (e *Error) Error() string {
	if e.err != nil {
		return "prong: " + e.Message + ": " + e.err.Error()
	}
	return "prong: " + e.Message
}

// Unwrap is the error that kept the call from reaching Prong, if any.
func (e *Error) Unwrap() error { return e.err }

// Options say where Prong is and how to reach it. The zero value is Prong itself, over http.DefaultClient's transport,
// with its signatures checked.
type Options struct {
	// BaseURL is Prong's API, for a local stack: DefaultBaseURL unless given.
	BaseURL string
	// HTTPClient makes the requests, http.DefaultClient's settings unless given. The client never follows a redirect,
	// whatever its CheckRedirect says: Prong never redirects an API call, and following one would send the key
	// elsewhere.
	HTTPClient *http.Client
	// Verify says which of Prong's keys to trust for what a host acts on: plugins.Get's plan and document, and the
	// change feed's, updates' and content's entries. An answer that doesn't check out fails with a *SignatureError.
	Verify VerifyOptions
	// SkipVerify turns the checks off, for a test or a publishable key's calls, whose answers carry no signature.
	SkipVerify bool
}

// Client calls Prong's methods with one embedder key. It's safe for concurrent use.
type Client struct {
	key      string
	baseURL  string
	http     *http.Client
	verifier *Verifier
}

// NewClient is a client with an embedder key: secret (prong_sk_…) from your backend, or sandbox (prong_test_…) while
// you build. A method that takes no key (agents.Signup) may be called with an empty one. opts may be nil.
func NewClient(key string, opts *Options) (*Client, error) {
	if opts == nil {
		opts = &Options{}
	}
	base := opts.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	base = strings.TrimRight(base, "/") + "/"
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("prong: base URL %q isn't an http or https URL", opts.BaseURL)
	}
	hc := http.Client{}
	if opts.HTTPClient != nil {
		hc = *opts.HTTPClient
	}
	hc.CheckRedirect = refuseRedirect
	c := &Client{key: key, baseURL: base, http: &hc}
	if !opts.SkipVerify {
		c.verifier = NewVerifier(IssuerOf(u), opts.Verify, &hc)
	}
	return c, nil
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return errors.New("prong doesn't redirect API calls; not following")
}

type envelope struct {
	Status string          `json:"status"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message  *string `json:"message"`
		Origin   Origin  `json:"origin"`
		Metadata *struct {
			Reason *Reason `json:"reason"`
		} `json:"metadata"`
	} `json:"error"`
}

var digits = regexp.MustCompile(`^[0-9]+$`)

// Call calls a method by name with a request, and decodes its result into resp. It fails with an *Error, or for an
// answer a host acts on whose signature doesn't check out, a *SignatureError. The method groups' functions call it;
// call it yourself only for a method this client doesn't have yet.
func (c *Client) Call(ctx context.Context, method string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("prong: %s: %w", method, err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+method, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("prong: %s: %w", method, err)
	}
	r.Header.Set("Content-Type", "application/json")
	if c.key != "" {
		r.Header.Set("Authorization", "Bearer "+c.key)
	}
	res, err := c.http.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("prong: %s: %w", method, ctx.Err())
		}
		return &Error{Message: "Couldn't reach Prong. Check the connection and try again.", Origin: OriginServer,
			Reason: ReasonUnavailable, err: err}
	}
	defer func() { _ = res.Body.Close() }()
	unexpected := func(err error) error {
		return &Error{Message: "Prong answered with something unexpected. Try again.", Origin: OriginServer,
			Reason: ReasonUnavailable, Status: res.StatusCode, err: err}
	}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("prong: %s: %w", method, ctx.Err())
		}
		return unexpected(err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		// A load balancer's or gateway's own answer, which isn't Prong's envelope.
		return unexpected(nil)
	}
	switch {
	case env.Status == "success" && env.Result != nil:
		result := env.Result
		if c.verifier != nil {
			if result, err = checkAnswer(ctx, c.verifier, method, body, result); err != nil {
				return err
			}
		}
		if resp == nil {
			return nil
		}
		if err := json.Unmarshal(result, resp); err != nil {
			return unexpected(err)
		}
		return nil
	case env.Status == "error" && env.Error != nil && env.Error.Message != nil &&
		(env.Error.Origin == OriginClient || env.Error.Origin == OriginServer) &&
		env.Error.Metadata != nil && env.Error.Metadata.Reason != nil:
		e := &Error{Message: *env.Error.Message, Origin: env.Error.Origin, Reason: *env.Error.Metadata.Reason,
			Status: res.StatusCode}
		if h := res.Header.Get("Retry-After"); digits.MatchString(h) {
			if s, err := strconv.ParseInt(h, 10, 32); err == nil {
				e.RetryAfter = time.Duration(s) * time.Second
			}
		}
		return e
	}
	return unexpected(nil)
}
