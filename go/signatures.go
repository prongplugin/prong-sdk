package prong

// Checking Prong's signatures on what a host acts on (https://prong.com/docs/signatures): the change feed's entries,
// updates and content, each a log entry Prong signed, and plans.

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The statements' types, each its JWS header's typ.
const (
	TypeEntry     = "prong-entry+jwt"
	TypePlan      = "prong-plan+jwt"
	TypeSelection = "prong-selection+jwt"
)

// alg is the one algorithm Prong signs with, ML-DSA-65 (RFC 9964).
const alg = "ML-DSA-65"

// JWK is a public key of Prong's, as its JWKS has it: kty AKP with pub, ML-DSA-65.
type JWK struct {
	Kty string `json:"kty"`
	Pub string `json:"pub"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// JWKS is a key set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// VerifyOptions say which of Prong's keys to trust. The zero value trusts the keys in the JWKS at the base URL's
// origin.
type VerifyOptions struct {
	// Keys pins these keys: nothing else is trusted, and the JWKS isn't fetched.
	Keys *JWKS
	// Issuer is Prong's origin, every statement's iss: the base URL's origin unless given.
	Issuer string
	// JWKSURL is where to fetch the JWKS: <Issuer>/.well-known/jwks.json unless given.
	JWKSURL string
	// Embedder is your agent's id at Prong, which plans and selections' removals name. Unless given, the first such
	// statement's is kept, and a statement naming another agent fails.
	Embedder int64
}

// SignatureError is an answer whose signature is missing or doesn't check out, or whose signed claims say something
// other than the answer does. Nothing in that answer should be acted on.
type SignatureError struct {
	Method string
	Err    error
}

func (e *SignatureError) Error() string { return "prong: " + e.Method + ": " + e.Err.Error() }

func (e *SignatureError) Unwrap() error { return e.Err }

// EntryClaims are the claims of a log entry, a release or a removal.
type EntryClaims struct {
	Iss        string   `json:"iss"`
	Iat        int64    `json:"iat"`
	Name       string   `json:"name"`
	Seq        int64    `json:"seq"`
	Entry      string   `json:"entry"`
	Reason     string   `json:"reason,omitempty"`
	Version    *string  `json:"version,omitempty"`
	Revision   string   `json:"revision,omitempty"`
	TreeSHA256 string   `json:"treeSha256,omitempty"`
	Levels     []string `json:"levels,omitempty"`
}

// SelectionClaims are the claims of a plugin leaving this agent's selection.
type SelectionClaims struct {
	Iss      string   `json:"iss"`
	Iat      int64    `json:"iat"`
	Exp      *float64 `json:"exp"`
	Embedder *int64   `json:"embedder"`
	Name     string   `json:"name"`
	Seq      int64    `json:"seq"`
	Reason   string   `json:"reason"`
}

// PlanClaims are the claims of a plan.
type PlanClaims struct {
	Iss      string   `json:"iss"`
	Iat      int64    `json:"iat"`
	Exp      *float64 `json:"exp"`
	Embedder *int64   `json:"embedder"`
	// Asked is the name the plan was asked for, which may be an alias of Name.
	Asked     string          `json:"asked"`
	Name      string          `json:"name"`
	Seq       int64           `json:"seq"`
	Host      string          `json:"host"`
	InstallID string          `json:"installId"`
	Plan      json.RawMessage `json:"plan"`
	Document  json.RawMessage `json:"document"`
}

const (
	// How often an unknown kid may make the JWKS be fetched again, and how long a fetched JWKS is used.
	refetchAfter = time.Minute
	jwksMaxAge   = time.Hour
	// How long a copy of the JWKS is trusted while it can't be fetched again: past that, a key Prong withdrew mustn't
	// still be trusted, so nothing verifies until the JWKS can be fetched.
	jwksStale   = 24 * time.Hour
	jwksTimeout = 10 * time.Second
	// The clock skew allowed on a statement's expiry.
	skew = 300 * time.Second
)

// IssuerOf is the issuer a client at base URL u expects: its origin, with a loopback address read as localhost, which
// is how a local stack names itself.
func IssuerOf(u *url.URL) string {
	host := u.Host
	if h := u.Hostname(); h == "127.0.0.1" || h == "::1" {
		host = "localhost"
		if p := u.Port(); p != "" {
			host += ":" + p
		}
	}
	return u.Scheme + "://" + host
}

// Verifier checks statements against Prong's keys, fetching and keeping its JWKS unless keys are pinned. It's safe for
// concurrent use.
type Verifier struct {
	issuer string
	url    string
	pinned *JWKS
	http   *http.Client

	mu       sync.Mutex
	embedder int64
	keys     map[string]*mldsa.PublicKey
	loaded   bool
	// fetchedAt is when the JWKS last came; triedAt when it was last asked for, whether or not it came, so a failing
	// endpoint is tried at most once a minute, not once per statement checked.
	fetchedAt, triedAt time.Time
	lastErr            error
}

// NewVerifier is a verifier for statements issued by issuer (an origin, as IssuerOf gives), fetching the JWKS with hc
// (http.DefaultClient if nil) unless opts pins keys.
func NewVerifier(issuer string, opts VerifyOptions, hc *http.Client) *Verifier {
	if opts.Issuer != "" {
		issuer = opts.Issuer
	}
	jwks := opts.JWKSURL
	if jwks == "" {
		jwks = issuer + "/.well-known/jwks.json"
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Verifier{issuer: issuer, url: jwks, pinned: opts.Keys, http: hc, embedder: opts.Embedder}
}

// Issuer is the iss every statement must carry.
func (v *Verifier) Issuer() string { return v.issuer }

// fresh checks a statement that names an agent and expires: it names this agent (the one pinned, or the first seen),
// and it hasn't expired.
func (v *Verifier) fresh(exp *float64, embedder *int64) error {
	if exp == nil || *exp+skew.Seconds() < float64(time.Now().UnixNano())/1e9 {
		return errors.New("the statement expired")
	}
	if embedder == nil {
		return errors.New("the statement names no agent")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.embedder == 0 {
		v.embedder = *embedder
	}
	if *embedder != v.embedder {
		return fmt.Errorf("the statement is for agent %d, not %d", *embedder, v.embedder)
	}
	return nil
}

func parseKeys(set *JWKS) map[string]*mldsa.PublicKey {
	keys := map[string]*mldsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "AKP" || k.Alg != alg || k.Kid == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.Pub)
		if err != nil {
			continue
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	return keys
}

func (v *Verifier) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return err
	}
	hc := *v.http
	hc.CheckRedirect = refuseRedirect
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching %s: %d", v.url, res.StatusCode)
	}
	var set JWKS
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("fetching %s: %w", v.url, err)
	}
	v.keys = parseKeys(&set)
	v.fetchedAt = time.Now()
	return nil
}

func (v *Verifier) key(ctx context.Context, kid string) (*mldsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.pinned != nil {
		if !v.loaded {
			v.keys, v.loaded = parseKeys(v.pinned), true
		}
		return v.keys[kid], nil
	}
	now := time.Now()
	_, known := v.keys[kid]
	wanted := v.fetchedAt.IsZero() || now.Sub(v.fetchedAt) > jwksMaxAge || !known
	if wanted && now.Sub(v.triedAt) > refetchAfter {
		v.triedAt = now
		v.lastErr = v.refresh(ctx)
	}
	// A copy that's merely old still serves, for a while; with none, nothing can be checked.
	if v.fetchedAt.IsZero() || time.Since(v.fetchedAt) > jwksStale {
		if v.lastErr != nil {
			return nil, fmt.Errorf("couldn't fetch Prong's keys: %w", v.lastErr)
		}
		return nil, errors.New("couldn't fetch Prong's keys")
	}
	return v.keys[kid], nil
}

// Verify checks one statement of type typ and decodes its claims into claims, which may be nil.
func (v *Verifier) Verify(ctx context.Context, token, typ string, claims any) error {
	if token == "" {
		return errors.New("not signed")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("not a compact JWS")
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  *string         `json:"kid"`
		Typ  string          `json:"typ"`
		Crit json.RawMessage `json:"crit"`
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(h, &header) != nil {
		return errors.New("its header isn't base64url JSON")
	}
	if header.Alg != alg || header.Typ != typ || header.Crit != nil || header.Kid == nil {
		return errors.New("not an ML-DSA-65 " + typ)
	}
	key, err := v.key(ctx, *header.Kid)
	if err != nil {
		return err
	}
	if key == nil {
		return fmt.Errorf("signed by key %s, which isn't Prong's", *header.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
		return errors.New("its signature doesn't match")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("its payload isn't base64url")
	}
	var iss struct {
		Iss any `json:"iss"`
	}
	if err := json.Unmarshal(payload, &iss); err != nil {
		return errors.New("its payload isn't JSON")
	}
	if iss.Iss != v.issuer {
		return fmt.Errorf("issued by %v, not %s", iss.Iss, v.issuer)
	}
	if claims != nil {
		if err := json.Unmarshal(payload, claims); err != nil {
			return fmt.Errorf("its claims: %w", err)
		}
	}
	return nil
}

// FileDigest is a file of a release as its tree digest covers it: its path and the hex SHA-256 of its contents.
type FileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// TreeSHA256 is the digest of a release's files, as a log entry's treeSha256 has it: empty for none.
func TreeSHA256(files []FileDigest) string {
	if len(files) == 0 {
		return ""
	}
	sorted := slices.Clone(files)
	// As bytes, as Prong sorts them.
	slices.SortFunc(sorted, func(a, b FileDigest) int { return strings.Compare(a.Path, b.Path) })
	h := sha256.New()
	for _, f := range sorted {
		_, _ = io.WriteString(h, f.Path+"\x00"+f.SHA256+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// signed is the part of a feed entry, update or content answer its statement covers.
type signed struct {
	Name    *string  `json:"name"`
	Seq     *float64 `json:"seq"`
	Version *string  `json:"version"`
	Removed *struct {
		Reason string `json:"reason"`
	} `json:"removed"`
	Signature string `json:"signature"`
	// Files is the release's files, where the answer has them; a null or missing list is none.
	Files json.RawMessage `json:"files"`
	Card  *struct {
		Version *string `json:"version"`
	} `json:"card"`
}

type file struct {
	FileDigest
	URL *string `json:"url"`
}

// checkEntry checks the statement of one feed entry, update or content answer against what it says, and that it's
// past the seq held, where one is (a removal is always after the release it removes; a selection's names the release
// that left).
func checkEntry(ctx context.Context, v *Verifier, s *signed, withFiles bool, held *int64) error {
	if s.Name == nil || s.Seq == nil {
		return errors.New("an entry without a name and seq")
	}
	name, seq := *s.Name, int64(*s.Seq)
	hasFiles := withFiles && len(s.Files) > 0
	// A removal carries no files: files come only under a release's statement, which covers them.
	if s.Removed != nil && hasFiles {
		return fmt.Errorf("%s %d is a removal that came with files", name, seq)
	}
	if s.Removed != nil && s.Removed.Reason == "notInSelection" {
		var c SelectionClaims
		if err := v.Verify(ctx, s.Signature, TypeSelection, &c); err != nil {
			return err
		}
		if c.Name != name || c.Seq != seq || c.Reason != "notInSelection" {
			return fmt.Errorf("the signed claims are %s %d leaving, not %s %d", c.Name, c.Seq, name, seq)
		}
		if err := v.fresh(c.Exp, c.Embedder); err != nil {
			return err
		}
		if held != nil && c.Seq < *held {
			return fmt.Errorf("%s left at %d, before the %d held", name, c.Seq, *held)
		}
		return nil
	}
	var c EntryClaims
	if err := v.Verify(ctx, s.Signature, TypeEntry, &c); err != nil {
		return err
	}
	if c.Name != name || c.Seq != seq {
		return fmt.Errorf("the signed claims are of %s %d, not %s %d", c.Name, c.Seq, name, seq)
	}
	if s.Removed != nil {
		if c.Entry != "removal" || c.Reason != s.Removed.Reason {
			reason := ""
			if c.Reason != "" {
				reason = " (" + c.Reason + ")"
			}
			return fmt.Errorf("%s %d is signed as a %s%s, not a %s removal", name, seq, c.Entry, reason, s.Removed.Reason)
		}
		if held != nil && c.Seq <= *held {
			return fmt.Errorf("%s's removal at %d isn't past the %d held", name, c.Seq, *held)
		}
		return nil
	}
	if c.Entry != "release" || s.Version != nil && (c.Version == nil || *c.Version != *s.Version) {
		return fmt.Errorf("%s %d is signed as %s %s, not release %s", name, seq, c.Entry, deref(c.Version), deref(s.Version))
	}
	if held != nil && c.Seq < *held {
		return fmt.Errorf("%s's release %d is before the %d held", name, c.Seq, *held)
	}
	if !hasFiles && held != nil && c.Seq > *held && c.TreeSHA256 != "" {
		return fmt.Errorf("%s's release %d came without its files", name, c.Seq)
	}
	if hasFiles {
		var files []file
		if s.Files[0] != '[' || json.Unmarshal(s.Files, &files) != nil {
			return fmt.Errorf("%s %d's files aren't the ones signed", name, seq)
		}
		digests := make([]FileDigest, len(files))
		for i, f := range files {
			digests[i] = f.FileDigest
		}
		if TreeSHA256(digests) != c.TreeSHA256 {
			return fmt.Errorf("%s %d's files aren't the ones signed", name, seq)
		}
		// The signature covers each file's digest, not its URL: fetch it by digest, from Prong, with the key.
		for _, f := range files {
			if f.URL != nil && *f.URL != "/v1/files/"+f.SHA256 {
				// The URL itself stays out of the message, which hosts log: it may carry a token.
				return fmt.Errorf("%s's file %s is to be fetched from elsewhere than by its digest", name, f.SHA256)
			}
		}
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// checkChosen checks that a signed plan connects each server where asked, or at its default where nothing was: a plan
// signed for another of a server's choices is as genuine. One asked for by its installId is at the addresses that was
// issued for, which the request needn't name.
func checkChosen(plan json.RawMessage, asked map[string]string, byID bool) error {
	var p struct {
		Servers map[string]struct {
			Remote struct {
				URL string `json:"url"`
			} `json:"remote"`
			Choices []struct {
				URL     string `json:"url"`
				Default bool   `json:"default"`
			} `json:"choices"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return errors.New("the signed plan isn't a plan")
	}
	for key, s := range p.Servers {
		want, ok := asked[key]
		for _, c := range s.Choices {
			if !ok && !byID && c.Default {
				want, ok = c.URL, true
			}
		}
		if ok && s.Remote.URL != want {
			return fmt.Errorf("the signed plan connects server %s at another of its choices than was asked", key)
		}
	}
	return nil
}

// checkAnswer checks the signatures of an answer to one of the methods whose answers a host acts on, and returns the
// answer with a plan and document from the signed claims. Other methods' answers pass as they are.
func checkAnswer(ctx context.Context, v *Verifier, method string, request, answer json.RawMessage) (json.RawMessage, error) {
	out, err := check(ctx, v, method, request, answer)
	if err != nil {
		return nil, &SignatureError{Method: method, Err: err}
	}
	return out, nil
}

func check(ctx context.Context, v *Verifier, method string, request, answer json.RawMessage) (json.RawMessage, error) {
	switch method {
	case "plugins.Get":
		var req struct {
			Name      *string           `json:"name"`
			Host      string            `json:"host"`
			Seq       float64           `json:"seq"`
			InstallID string            `json:"installId"`
			Servers   map[string]string `json:"servers"`
		}
		var a struct {
			Signature string `json:"signature"`
			Plan      struct {
				Seq       *float64 `json:"seq"`
				InstallID *string  `json:"installId"`
			} `json:"plan"`
		}
		_ = json.Unmarshal(request, &req)
		if err := json.Unmarshal(answer, &a); err != nil {
			return nil, errors.New("the answer isn't an object")
		}
		var c PlanClaims
		if err := v.Verify(ctx, a.Signature, TypePlan, &c); err != nil {
			return nil, err
		}
		host := req.Host
		if host == "" {
			host = "agent-plugins"
		}
		if err := v.fresh(c.Exp, c.Embedder); err != nil {
			return nil, err
		}
		if req.Name == nil || c.Asked != *req.Name || c.Host != host ||
			a.Plan.Seq == nil || c.Seq != int64(*a.Plan.Seq) || c.InstallID != deref(a.Plan.InstallID) ||
			req.Seq > 0 && float64(c.Seq) != req.Seq ||
			req.InstallID != "" && c.InstallID != req.InstallID {
			return nil, fmt.Errorf("the signed plan is for %s %d on %s, not what was asked", c.Name, c.Seq, c.Host)
		}
		if err := checkChosen(c.Plan, req.Servers, req.InstallID != ""); err != nil {
			return nil, err
		}
		// The signed plan and document, not the fields beside them.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(answer, &fields); err != nil {
			return nil, errors.New("the answer isn't an object")
		}
		fields["plan"], fields["document"] = c.Plan, c.Document
		return json.Marshal(fields)
	case "plugins.Content":
		var req struct {
			Name         string  `json:"name"`
			InstalledSeq float64 `json:"installedSeq"`
		}
		_ = json.Unmarshal(request, &req)
		var s signed
		if err := json.Unmarshal(answer, &s); err != nil {
			return nil, errors.New("the answer isn't an object")
		}
		if s.Name == nil || *s.Name != req.Name {
			return nil, fmt.Errorf("the answer is for %s, not %s: ask by the plugin's own name", deref(s.Name), req.Name)
		}
		if len(s.Files) == 0 || s.Files[0] != '[' {
			return nil, errors.New("the answer has no files")
		}
		if s.Removed != nil {
			return nil, errors.New("content comes only from a release, not a removal")
		}
		// Not a release older than the one installed, which a cache could replay.
		var held *int64
		if req.InstalledSeq > 0 {
			held = new(int64(req.InstalledSeq))
		}
		if err := checkEntry(ctx, v, &s, true, held); err != nil {
			return nil, err
		}
		return answer, nil
	case "plugins.Updates":
		var req struct {
			Plugins []struct {
				Name string  `json:"name"`
				Seq  float64 `json:"seq"`
			} `json:"plugins"`
		}
		_ = json.Unmarshal(request, &req)
		var a struct {
			Plugins []signed `json:"plugins"`
		}
		if err := json.Unmarshal(answer, &a); err != nil {
			return nil, errors.New("the answer isn't an object")
		}
		if len(a.Plugins) != len(req.Plugins) {
			return nil, fmt.Errorf("%d answers for %d plugins asked about", len(a.Plugins), len(req.Plugins))
		}
		for i := range a.Plugins {
			u, held := &a.Plugins[i], req.Plugins[i]
			// In the order asked, each by the name asked: ask by the plugin's own name, not an alias.
			if u.Name == nil || *u.Name != held.Name {
				return nil, fmt.Errorf("answer %d is for %s, not %s", i, deref(u.Name), held.Name)
			}
			if err := checkEntry(ctx, v, u, true, new(int64(held.Seq))); err != nil {
				return nil, err
			}
		}
		return answer, nil
	case "plugins.Changes":
		var a struct {
			Entries []signed `json:"entries"`
		}
		if err := json.Unmarshal(answer, &a); err != nil {
			return nil, errors.New("the answer isn't an object")
		}
		for i := range a.Entries {
			e := &a.Entries[i]
			if e.Card != nil {
				e.Version = e.Card.Version
			} else {
				e.Version = nil
			}
			if err := checkEntry(ctx, v, e, false, nil); err != nil {
				return nil, err
			}
		}
		return answer, nil
	}
	return answer, nil
}
