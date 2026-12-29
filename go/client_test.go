package prong_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	prong "github.com/prongplugin/prong-sdk/go"
	"github.com/prongplugin/prong-sdk/go/plugins"
)

// roundTrip answers requests in process.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int, body string, header ...string) *http.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func client(t *testing.T, rt roundTrip) *prong.Client {
	t.Helper()
	c, err := prong.NewClient("prong_sk_x", &prong.Options{BaseURL: "https://prong.test/v1",
		HTTPClient: &http.Client{Transport: rt}, SkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCallSendsTheKeyAndDecodesTheResult(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.String() != "https://prong.test/v1/plugins.Search" || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "Bearer prong_sk_x" || string(body) != `{"query":"github"}` {
			t.Errorf("sent %s %s %q %s", r.Method, r.URL, r.Header.Get("Authorization"), body)
		}
		return answer(200, `{"status":"success","result":{"plugins":[{"name":"github"}]}}`), nil
	})
	got, err := plugins.Search(t.Context(), c, &plugins.SearchRequest{Query: "github"})
	if err != nil || len(got.Plugins) != 1 || got.Plugins[0].Name != "github" {
		t.Fatalf("Search = %+v, %v", got, err)
	}
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   prong.Error
	}{
		{"Prong's envelope", 429, `{"status":"error","error":{"message":"Slow down.","origin":"client","metadata":{"reason":"rateLimited"}}}`,
			prong.Error{Message: "Slow down.", Origin: prong.OriginClient, Reason: prong.ReasonRateLimited, Status: 429, RetryAfter: 7 * time.Second}},
		{"a gateway's page", 502, `<html>Bad gateway</html>`,
			prong.Error{Origin: prong.OriginServer, Reason: prong.ReasonUnavailable, Status: 502}},
		{"no connection", 0, "", prong.Error{Origin: prong.OriginServer, Reason: prong.ReasonUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := client(t, func(*http.Request) (*http.Response, error) {
				if tc.status == 0 {
					return nil, errors.New("connection refused")
				}
				return answer(tc.status, tc.body, "Retry-After", "7"), nil
			})
			_, err := plugins.Search(t.Context(), c, nil)
			var e *prong.Error
			if !errors.As(err, &e) || e.Origin != tc.want.Origin || e.Reason != tc.want.Reason || e.Status != tc.want.Status ||
				e.RetryAfter != tc.want.RetryAfter || tc.want.Message != "" && e.Message != tc.want.Message {
				t.Errorf("err = %#v, want %#v", err, tc.want)
			}
		})
	}
}

// Prong never redirects an API call, so a redirect is refused rather than carrying the key elsewhere.
func TestRedirectIsNotFollowed(t *testing.T) {
	var leaked bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") != ""
	}))
	defer elsewhere.Close()
	prongSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer prongSrv.Close()
	c, err := prong.NewClient("prong_sk_x", &prong.Options{BaseURL: prongSrv.URL + "/v1/", SkipVerify: true,
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = plugins.Search(t.Context(), c, nil)
	var e *prong.Error
	if !errors.As(err, &e) || e.Reason != prong.ReasonUnavailable || leaked {
		t.Errorf("err = %v, key sent elsewhere: %v", err, leaked)
	}
}

func TestKeylessCallSendsNoAuthorization(t *testing.T) {
	c, err := prong.NewClient("", &prong.Options{BaseURL: "https://prong.test/v1/", SkipVerify: true,
		HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if _, ok := r.Header["Authorization"]; ok {
				t.Error("an empty key went as a bearer token")
			}
			return answer(200, `{"status":"success","result":{}}`), nil
		})}})
	if err != nil {
		t.Fatal(err)
	}
	var out json.RawMessage
	if err := c.Call(t.Context(), "agents.Signup", struct{}{}, &out); err != nil {
		t.Fatal(err)
	}
}
