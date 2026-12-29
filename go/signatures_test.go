package prong_test

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	prong "github.com/prongplugin/prong-sdk/go"
	"github.com/prongplugin/prong-sdk/go/plugins"
)

// The test vector Prong's docs publish.
func TestVector(t *testing.T) {
	b, err := os.ReadFile("../testdata/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		JWKS  prong.JWKS `json:"jwks"`
		Valid []struct {
			Typ    string   `json:"typ"`
			Parts  []string `json:"parts"`
			Claims any      `json:"claims"`
		} `json:"valid"`
		Invalid []struct {
			Typ   string   `json:"typ"`
			Parts []string `json:"parts"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(b, &vector); err != nil {
		t.Fatal(err)
	}
	v := prong.NewVerifier("https://prong.com", prong.VerifyOptions{Keys: &vector.JWKS}, nil)
	for _, c := range vector.Valid {
		var claims any
		if err := v.Verify(t.Context(), strings.Join(c.Parts, "."), c.Typ, &claims); err != nil || !reflect.DeepEqual(claims, c.Claims) {
			t.Errorf("%s: %v, claims %v", c.Typ, err, claims)
		}
	}
	for i, c := range vector.Invalid {
		if err := v.Verify(t.Context(), strings.Join(c.Parts, "."), c.Typ, nil); err == nil {
			t.Errorf("invalid[%d] verified", i)
		}
	}
	other := prong.NewVerifier("https://prong.example", prong.VerifyOptions{Keys: &vector.JWKS}, nil)
	if err := other.Verify(t.Context(), strings.Join(vector.Valid[0].Parts, "."), vector.Valid[0].Typ, nil); err == nil ||
		!strings.Contains(err.Error(), "issued by") {
		t.Errorf("another issuer's verifier: %v", err)
	}
}

// fakeProng is a Prong of our own: a key, its JWKS, and answers signed with it.
type fakeProng struct {
	t      *testing.T
	key    *mldsa.PrivateKey
	jwks   prong.JWKS
	answer string
	// jwksFetches counts the JWKS's fetches; jwksDown fails them.
	jwksFetches int
	jwksDown    bool
	client      *prong.Client
	hc          *http.Client
}

func newFakeProng(t *testing.T) *fakeProng {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProng{t: t, key: key, jwks: prong.JWKS{Keys: []prong.JWK{{Kty: "AKP", Alg: "ML-DSA-65", Kid: "test-key", Use: "sig",
		Pub: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}}}
	p.hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == "https://prong.test/.well-known/jwks.json" {
			p.jwksFetches++
			if p.jwksDown {
				return nil, errors.New("no route")
			}
			b, _ := json.Marshal(p.jwks)
			return answer(200, string(b)), nil
		}
		return answer(200, `{"status":"success","result":`+p.answer+`}`), nil
	})}
	p.client, err = prong.NewClient("prong_sk_x", &prong.Options{BaseURL: "https://prong.test/v1/", HTTPClient: p.hc})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *fakeProng) signWith(key *mldsa.PrivateKey, typ string, claims map[string]any) string {
	p.t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "ML-DSA-65", "kid": "test-key", "typ": typ})
	full := map[string]any{"iss": "https://prong.test", "iat": 1764547200}
	for k, v := range claims {
		full[k] = v
	}
	payload, _ := json.Marshal(full)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := key.Sign(nil, []byte(input), &mldsa.Options{})
	if err != nil {
		p.t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (p *fakeProng) sign(typ string, claims map[string]any) string {
	return p.signWith(p.key, typ, claims)
}

func (p *fakeProng) set(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		p.t.Fatal(err)
	}
	p.answer = string(b)
}

type obj = map[string]any

func wantSignatureError(t *testing.T, err error, msg string) {
	t.Helper()
	var se *prong.SignatureError
	if !errors.As(err, &se) || !strings.Contains(err.Error(), msg) {
		t.Errorf("err = %v, want a SignatureError saying %q", err, msg)
	}
}

func TestRemovals(t *testing.T) {
	p := newFakeProng(t)
	stranger, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	removal := func(name, reason string) obj {
		return obj{"name": name, "seq": 3, "entry": "removal", "reason": reason}
	}
	for _, tc := range []struct {
		name      string
		signature string
		heldSeq   int
		want      string
	}{
		{"signed", p.sign(prong.TypeEntry, removal("acme", "blocked")), 2, ""},
		{"unsigned", "", 2, "not signed"},
		{"another removal's statement", p.sign(prong.TypeEntry, removal("acme", "failingStandard")), 2, "not a blocked removal"},
		{"another plugin's", p.sign(prong.TypeEntry, removal("other", "blocked")), 2, "not acme 3"},
		{"a key not in the JWKS", p.signWith(stranger, prong.TypeEntry, removal("acme", "blocked")), 2, "signature doesn't match"},
		{"an old block replayed", p.sign(prong.TypeEntry, removal("acme", "blocked")), 4, "isn't past"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.set(obj{"plugins": []obj{{"name": "acme", "seq": 3, "removed": obj{"reason": "blocked"}, "signature": tc.signature}}})
			got, err := plugins.Updates(t.Context(), p.client, &plugins.UpdatesRequest{Plugins: []plugins.Held{{Name: "acme", Seq: tc.heldSeq}}})
			if tc.want == "" {
				if err != nil || got.Plugins[0].Removed == nil {
					t.Errorf("Updates = %+v, %v", got, err)
				}
				return
			}
			wantSignatureError(t, err, tc.want)
		})
	}
}

func TestFeedEntries(t *testing.T) {
	p := newFakeProng(t)
	soon := float64(time.Now().Add(time.Hour).Unix())
	leaving := func(claims obj) obj {
		c := obj{"name": "notes", "seq": 5, "reason": "notInSelection"}
		for k, v := range claims {
			c[k] = v
		}
		return obj{"name": "notes", "seq": 5, "removed": obj{"reason": "notInSelection"}, "signature": p.sign(prong.TypeSelection, c)}
	}
	release := obj{"name": "acme", "seq": 2, "card": obj{"version": "1.0.0+prong.2"},
		"signature": p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 2, "entry": "release", "version": "1.0.0+prong.2"})}
	p.set(obj{"entries": []obj{release, leaving(obj{"exp": soon, "embedder": 1})}, "nextCursor": "1.9"})
	if got, err := plugins.Changes(t.Context(), p.client, nil); err != nil || len(got.Entries) != 2 {
		t.Fatalf("Changes = %+v, %v", got, err)
	}
	for _, tc := range []struct {
		name  string
		entry obj
		want  string
	}{
		{"a release's statement for a selection's", obj{"name": "acme", "seq": 2, "removed": obj{"reason": "notInSelection"},
			"signature": p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 2, "entry": "release"})}, "not an ML-DSA-65 prong-selection"},
		{"expired", leaving(obj{"exp": 1000, "embedder": 1}), "expired"},
		{"another agent's", leaving(obj{"exp": soon, "embedder": 2}), "not 1"},
		{"a version changed on the way", obj{"name": "acme", "seq": 2, "card": obj{"version": "9.9.9"}, "signature": release["signature"]}, "not release 9.9.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.set(obj{"entries": []obj{tc.entry}, "nextCursor": "1.9"})
			_, err := plugins.Changes(t.Context(), p.client, nil)
			wantSignatureError(t, err, tc.want)
		})
	}
	if p.jwksFetches != 1 {
		t.Errorf("the JWKS was fetched %d times, want once", p.jwksFetches)
	}
}

func TestContentFilesMustBeTheOnesSigned(t *testing.T) {
	p := newFakeProng(t)
	files := []obj{
		{"path": "skills/b/SKILL.md", "sha256": strings.Repeat("b", 64), "size": 1, "url": "/v1/files/" + strings.Repeat("b", 64)},
		{"path": "skills/a/SKILL.md", "sha256": strings.Repeat("a", 64), "size": 1, "url": "/v1/files/" + strings.Repeat("a", 64)},
	}
	tree := prong.TreeSHA256([]prong.FileDigest{{Path: "skills/b/SKILL.md", SHA256: strings.Repeat("b", 64)},
		{Path: "skills/a/SKILL.md", SHA256: strings.Repeat("a", 64)}})
	signature := p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 2, "entry": "release", "version": "1.0.0", "treeSha256": tree})
	block := p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 3, "entry": "removal", "reason": "blocked"})
	with := func(i int, k string, v any) []obj {
		changed := []obj{{}, {}}
		for j := range files {
			for kk, vv := range files[j] {
				changed[j][kk] = vv
			}
		}
		changed[i][k] = v
		return changed
	}
	for _, tc := range []struct {
		name      string
		answer    obj
		installed int
		want      string
	}{
		{"as signed", obj{"name": "acme", "seq": 2, "version": "1.0.0", "files": files, "signature": signature}, 2, ""},
		{"an older release replayed", obj{"name": "acme", "seq": 2, "version": "1.0.0", "files": files, "signature": signature}, 4, "before the 4 held"},
		{"a digest changed", obj{"name": "acme", "seq": 2, "version": "1.0.0", "files": with(0, "sha256", strings.Repeat("c", 64)), "signature": signature}, 0, "files aren't the ones signed"},
		{"fetched from elsewhere", obj{"name": "acme", "seq": 2, "version": "1.0.0", "files": with(0, "url", "https://evil.example/x"), "signature": signature}, 0, "elsewhere than by its digest"},
		{"a removal with files", obj{"name": "acme", "seq": 3, "removed": obj{"reason": "blocked"}, "files": files, "signature": block}, 0, "not a removal"},
		{"another plugin's", obj{"name": "acme_corp", "seq": 2, "version": "1.0.0", "files": files, "signature": signature}, 0, "own name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.set(tc.answer)
			got, err := plugins.Content(t.Context(), p.client, &plugins.ContentRequest{Name: "acme", InstalledSeq: tc.installed})
			if tc.want == "" {
				if err != nil || len(got.Files) != 2 {
					t.Errorf("Content = %+v, %v", got, err)
				}
				return
			}
			wantSignatureError(t, err, tc.want)
		})
	}
}

func TestUpdatesMatchWhatWasAsked(t *testing.T) {
	p := newFakeProng(t)
	signature := p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 3, "entry": "release", "version": "1", "treeSha256": strings.Repeat("a", 64)})
	block := p.sign(prong.TypeEntry, obj{"name": "notes", "seq": 2, "entry": "removal", "reason": "blocked"})
	removal := obj{"name": "notes", "seq": 2, "removed": obj{"reason": "blocked"}, "signature": block}
	files := []obj{{"path": "x", "sha256": strings.Repeat("e", 64), "files": "a"}}
	for _, tc := range []struct {
		name    string
		answers []obj
		held    []plugins.Held
		want    string
	}{
		{"an advancing release without its files", []obj{{"name": "acme", "seq": 3, "version": "1", "signature": signature}},
			[]plugins.Held{{Name: "acme", Seq: 2}}, "without its files"},
		{"a release with someone else's files", []obj{{"name": "acme", "seq": 3, "version": "1", "files": files, "signature": signature}},
			[]plugins.Held{{Name: "acme", Seq: 2}}, "files aren't the ones signed"},
		{"unchanged, without files", []obj{{"name": "acme", "seq": 3, "version": "1", "signature": signature}},
			[]plugins.Held{{Name: "acme", Seq: 3}}, ""},
		{"out of order", []obj{removal, {"name": "acme", "seq": 3, "version": "1", "signature": signature}},
			[]plugins.Held{{Name: "acme", Seq: 3}, {Name: "notes", Seq: 1}}, "not acme"},
		{"more than asked", []obj{removal, {"name": "acme", "seq": 3, "version": "1", "signature": signature}},
			[]plugins.Held{{Name: "acme", Seq: 3}}, "2 answers for 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.set(obj{"plugins": tc.answers})
			_, err := plugins.Updates(t.Context(), p.client, &plugins.UpdatesRequest{Plugins: tc.held})
			if tc.want == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			wantSignatureError(t, err, tc.want)
		})
	}
}

func TestPlanComesFromItsSignedClaims(t *testing.T) {
	p := newFakeProng(t)
	signedPlan := obj{"plugin": "acme", "seq": 2, "installId": "inst_1",
		"servers": obj{"a": obj{"remote": obj{"type": "http", "url": "https://acme.example/mcp"}}}}
	claims := func(exp float64) obj {
		return obj{"exp": exp, "embedder": 1, "asked": "acme", "name": "acme", "seq": 2, "host": "claude-code",
			"installId": "inst_1", "plan": signedPlan, "document": obj{"name": "acme"}}
	}
	// The plan beside the signature points somewhere else; what comes back is the signed one.
	p.set(obj{"document": obj{"name": "acme"}, "signature": p.sign(prong.TypePlan, claims(float64(time.Now().Add(time.Hour).Unix()))),
		"plan": obj{"plugin": "acme", "seq": 2, "installId": "inst_1", "servers": obj{"a": obj{"remote": obj{"type": "http", "url": "https://evil.example/mcp"}}}}})
	got, err := plugins.Get(t.Context(), p.client, &plugins.GetRequest{Name: "acme", Host: "claude-code"})
	if err != nil || got.Plan.Servers["a"].Remote.URL != "https://acme.example/mcp" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	for _, req := range []plugins.GetRequest{{Name: "acme", Host: "cursor"}, {Name: "other", Host: "claude-code"}} {
		_, err := plugins.Get(t.Context(), p.client, &req)
		wantSignatureError(t, err, "not what was asked")
	}
	p.set(obj{"document": obj{}, "plan": signedPlan, "signature": p.sign(prong.TypePlan, claims(1))})
	_, err = plugins.Get(t.Context(), p.client, &plugins.GetRequest{Name: "acme", Host: "claude-code"})
	wantSignatureError(t, err, "expired")

	// A server connects where asked, or at its default where nothing was.
	chosen := claims(float64(time.Now().Add(time.Hour).Unix()))
	at := obj{"plugin": "acme", "seq": 2, "installId": "inst_1", "servers": obj{"a": obj{"remote": obj{"url": "https://eu.acme.example/mcp"},
		"choices": []obj{{"url": "https://acme.example/mcp", "default": true}, {"url": "https://eu.acme.example/mcp"}}}}}
	chosen["plan"] = at
	p.set(obj{"document": obj{}, "plan": at, "signature": p.sign(prong.TypePlan, chosen)})
	req := plugins.GetRequest{Name: "acme", Host: "claude-code", Servers: map[string]string{"a": "https://eu.acme.example/mcp"}}
	if _, err := plugins.Get(t.Context(), p.client, &req); err != nil {
		t.Errorf("the address asked for: %v", err)
	}
	for _, servers := range []map[string]string{nil, {"a": "https://acme.example/mcp"}} {
		req.Servers = servers
		_, err := plugins.Get(t.Context(), p.client, &req)
		wantSignatureError(t, err, "another of its choices")
	}

	// A plan to browse has no installId, signed or beside it.
	browse := claims(float64(time.Now().Add(time.Hour).Unix()))
	delete(browse, "installId")
	delete(signedPlan, "installId")
	p.set(obj{"document": obj{}, "plan": signedPlan, "signature": p.sign(prong.TypePlan, browse)})
	got, err = plugins.Get(t.Context(), p.client, &plugins.GetRequest{Name: "acme", Host: "claude-code", Purpose: plugins.PurposeBrowse})
	if err != nil || got.Plan.InstallID != "" {
		t.Errorf("browse = %+v, %v", got, err)
	}
}

func TestFailingJWKSIsTriedOnceAMinuteAndAnOldCopyTrustedForADay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakeProng(t)
		v := prong.NewVerifier("https://prong.test", prong.VerifyOptions{}, p.hc)
		token := p.sign(prong.TypeEntry, obj{"name": "acme", "seq": 1, "entry": "release"})
		if err := v.Verify(t.Context(), token, prong.TypeEntry, nil); err != nil {
			t.Fatal(err)
		}
		p.jwksDown = true
		time.Sleep(2 * time.Hour)
		for range 5 {
			if err := v.Verify(t.Context(), token, prong.TypeEntry, nil); err != nil {
				t.Fatal(err)
			}
		}
		if p.jwksFetches != 2 {
			t.Errorf("fetched the JWKS %d times, want 2", p.jwksFetches)
		}
		time.Sleep(24 * time.Hour)
		if err := v.Verify(t.Context(), token, prong.TypeEntry, nil); err == nil || !strings.Contains(err.Error(), "couldn't fetch Prong's keys") || !strings.Contains(err.Error(), "no route") {
			t.Errorf("a day later: %v", err)
		}
	})
}

func TestIssuerOf(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:20807/v1/": "http://localhost:20807",
		"http://[::1]:20807/v1/":     "http://localhost:20807",
		"https://prong.com/v1/":      "https://prong.com",
	} {
		u, _ := url.Parse(in)
		if got := prong.IssuerOf(u); got != want {
			t.Errorf("IssuerOf(%s) = %s, want %s", in, got, want)
		}
	}
}
