package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	prong "github.com/prongplugin/prong-sdk/go"
	"github.com/prongplugin/prong-sdk/go/oauth"
	"github.com/prongplugin/prong-sdk/go/outbox"
	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/reports"
	"github.com/prongplugin/prong-sdk/go/telemetry"
)

var (
	acme  = telemetry.ServerUse{PluginUse: telemetry.PluginUse{Name: "acme", Seq: 42, InstallID: "inst_a"}, Server: "acme"}
	notes = telemetry.ServerUse{PluginUse: telemetry.PluginUse{Name: "notes", Seq: 3, InstallID: "inst_n"}, Server: "notes"}
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const ok = `{"status":"success","result":{}}`

func refusal(reason string) string {
	return `{"status":"error","error":{"message":"no","origin":"client","metadata":{"reason":"` + reason + `"}}}`
}

// fakeProng answers from answers, then ok, and keeps what each call sent.
type fakeProng struct {
	mu      sync.Mutex
	answers []string
	sent    []sent
}

type sent struct{ method, body string }

func (p *fakeProng) client(t *testing.T) *prong.Client {
	c, err := prong.NewClient("prong_test_k", &prong.Options{SkipVerify: true, HTTPClient: &http.Client{Transport: roundTrip(
		func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			p.mu.Lock()
			defer p.mu.Unlock()
			p.sent = append(p.sent, sent{r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], string(b)})
			a := ok
			if len(p.answers) > 0 {
				a, p.answers = p.answers[0], p.answers[1:]
			}
			status := 200
			if strings.Contains(a, `"error"`) {
				status = 400
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(a))}, nil
		})}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *fakeProng) sessions() []reports.SessionRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []reports.SessionRequest
	for _, s := range p.sent {
		if s.method == "reports.Session" {
			var r reports.SessionRequest
			_ = json.Unmarshal([]byte(s.body), &r)
			out = append(out, r)
		}
	}
	return out
}

func setup(t *testing.T, opts telemetry.Options, answers ...string) (*telemetry.Telemetry, *fakeProng, *outbox.MemoryStore, *[]outbox.Event) {
	p := &fakeProng{answers: answers}
	store := outbox.NewMemoryStore(0)
	var events []outbox.Event
	opts.Client, opts.Interval = p.client(t), -1
	if opts.Outbox == nil {
		opts.Outbox = &outbox.Options{Store: store}
	}
	opts.Outbox.Log = func(e outbox.Event) { events = append(events, e) }
	return telemetry.New(opts), p, store, &events
}

// fakeMCP's CallTool does what each call's arguments say, taking 100ms.
type fakeMCP struct{}

func (fakeMCP) CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	time.Sleep(100 * time.Millisecond)
	switch behave := params.Arguments.(map[string]any)["behave"].(type) {
	case error:
		return nil, behave
	case string:
		if behave == "isError" {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "jane@example.com not found"}}}, nil
		}
		if behave == "cancel" {
			return nil, ctx.Err()
		}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Jane Doe, jane@example.com"}}}, nil
}

func call(ctx context.Context, c telemetry.ToolCaller, tool string, behave any) error {
	_, err := c.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"query": "Jane Doe", "behave": behave}})
	return err
}

func TestInstrumentCountsEachCallAsThePluginsAndSendsNoArgumentsOrResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tel, p, _, _ := setup(t, telemetry.Options{})
		c := tel.Instrument(fakeMCP{}, acme, "c1")
		ctx := t.Context()
		if err := call(ctx, c, "search", "ok"); err != nil {
			t.Fatal(err)
		}
		_ = call(ctx, c, "search", "isError")
		for _, err := range []error{
			fmt.Errorf("calling %q: %w", "tools/call", &jsonrpc.Error{Code: -32602, Message: "user jane not found"}),
			context.DeadlineExceeded,
			errors.New("connection reset"),
			// The go-sdk's mark on a request its transport refused, ahead of a 503's text.
			fmt.Errorf("%w: POST: Service Unavailable", &jsonrpc.Error{Code: -32005, Message: "rejected by transport"}),
			// The host's, not counted: a sign-in the server asked for, and the host's own cancel.
			fmt.Errorf("POST: %w", oauth.ErrSignInStarted),
			errors.New(`calling "tools/call": POST https://mcp.example/mcp: Unauthorized`),
		} {
			_ = call(ctx, c, "update", err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_ = call(canceled, c, "update", "cancel")

		tel.Session("c1").End(ctx)
		if err := tel.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		got := p.sessions()
		if len(got) != 1 {
			t.Fatalf("%d session reports, want 1", len(got))
		}
		r := got[0]
		if r.InstallID != "inst_a" || r.Name != "acme" || r.Seq != 42 || r.SessionID == "" || !r.EndedAt.Equal(time.Now()) {
			t.Errorf("report %+v", r)
		}
		if len(r.Calls) != 2 || r.Calls[0].ResultBytes == 0 {
			t.Fatalf("calls %+v", r.Calls)
		}
		r.Calls[0].ResultBytes = 0
		want := []reports.ToolCalls{
			{Server: "acme", Tool: "search", Calls: 2, Failed: 1, ErrorCodes: []string{"isError"}, LatencyMs: 200,
				LatencyBuckets: []int{2, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
			{Server: "acme", Tool: "update", Calls: 4, Failed: 4, ErrorCodes: []string{"-32602", "timeout"}, LatencyMs: 400,
				LatencyBuckets: []int{4, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		}
		if !reflect.DeepEqual(r.Calls, want) {
			t.Errorf("calls\n%+v, want\n%+v", r.Calls, want)
		}
		for _, s := range p.sent {
			for _, leak := range []string{"Jane", "jane", "not found", "connection reset", "behave"} {
				if strings.Contains(s.body, leak) {
					t.Errorf("%s sent %q", s.method, leak)
				}
			}
		}
	})
}

func TestSessionEndsAfterAnIdleGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tel, p, _, _ := setup(t, telemetry.Options{Idle: time.Minute})
		ctx := t.Context()
		c := tel.Instrument(fakeMCP{}, acme, "c1")
		_ = call(ctx, c, "search", "ok")
		first := tel.Session("c1").ID
		lastActive := time.Now()
		time.Sleep(time.Minute - time.Millisecond)
		_ = tel.Tick(ctx)
		if got := p.sessions(); len(got) != 0 {
			t.Fatalf("ended early: %+v", got)
		}
		time.Sleep(time.Millisecond)
		_ = tel.Tick(ctx)
		if got := p.sessions(); len(got) != 1 || got[0].SessionID != first || !got[0].EndedAt.Equal(lastActive) {
			t.Fatalf("after the gap: %+v", got)
		}
		_ = call(ctx, c, "search", "ok")
		if tel.Session("c1").ID == first {
			t.Error("the next call joined the ended session")
		}
		_ = call(ctx, tel.Instrument(fakeMCP{}, notes, "c2"), "list", "ok")
		_ = tel.Close(ctx)
		var names []string
		for _, r := range p.sessions() {
			names = append(names, r.Name)
		}
		// Close ends the open sessions in no particular order.
		slices.Sort(names)
		if strings.Join(names, ",") != "acme,acme,notes" {
			t.Errorf("reports for %v", names)
		}
	})
}

// A session kept and fed by hand stays open while it's used, and later calls go to the next.
func TestSessionFedByHand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tel, p, _, _ := setup(t, telemetry.Options{Idle: time.Minute})
		ctx := t.Context()
		s := tel.Session("c1")
		s.Call(acme, "search", telemetry.CallResult{OK: true})
		time.Sleep(50 * time.Second)
		s.Call(acme, "search", telemetry.CallResult{OK: true})
		last := time.Now()
		time.Sleep(50 * time.Second)
		_ = tel.Tick(ctx)
		if len(p.sessions()) != 0 {
			t.Fatal("ended while in use")
		}
		time.Sleep(10 * time.Second)
		_ = tel.Tick(ctx)
		got := p.sessions()
		if len(got) != 1 || got[0].Calls[0].Calls != 2 || !got[0].EndedAt.Equal(last) {
			t.Fatalf("%+v", got)
		}
		s.Use(notes.PluginUse)
		_ = tel.Close(ctx)
		if got := p.sessions(); len(got) != 2 || got[1].Name != "notes" || got[1].SessionID == s.ID {
			t.Errorf("%+v", got)
		}
	})
}

type flakyStore struct {
	*outbox.MemoryStore
	down bool
}

func (f *flakyStore) Add(ctx context.Context, r outbox.Report) error {
	if f.down {
		return errors.New("database down")
	}
	return f.MemoryStore.Add(ctx, r)
}

func TestReportTheStoreRefusesIsOfferedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &flakyStore{MemoryStore: outbox.NewMemoryStore(0), down: true}
		tel, p, _, _ := setup(t, telemetry.Options{Outbox: &outbox.Options{Store: store}})
		ctx := t.Context()
		s := tel.Session("")
		s.Call(acme, "search", telemetry.CallResult{OK: true})
		s.End(ctx)
		_ = tel.Tick(ctx)
		if len(p.sessions()) != 0 {
			t.Fatal("sent while the store was down")
		}
		store.down = false
		_ = tel.Tick(ctx)
		if got := p.sessions(); len(got) != 1 || got[0].SessionID != s.ID {
			t.Errorf("%+v", got)
		}
	})
}

// A Tick holds the reports of the sessions it ended until they're queued, where Close can't see them.
func TestCloseWaitsForARunningTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tel, p, _, _ := setup(t, telemetry.Options{Idle: time.Minute,
			Review: func(context.Context, telemetry.EndedSession) (*telemetry.Judgements, error) {
				time.Sleep(time.Minute)
				return nil, nil
			}})
		tel.Session("c1").Call(acme, "search", telemetry.CallResult{OK: true})
		time.Sleep(time.Minute)
		go func() { _ = tel.Tick(context.Background()) }()
		synctest.Wait()
		hurried, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		began := time.Now()
		_ = tel.Close(hurried)
		if took := time.Since(began); took > time.Second {
			t.Errorf("Close took %s, past its context's end", took)
		}
		_ = tel.Close(t.Context())
		if got := p.sessions(); len(got) != 1 {
			t.Errorf("%d sessions reported when Close returned, want 1", len(got))
		}
	})
}

func TestOutboxRetriesTheSameReportAndDropsWhatProngRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tel, p, store, events := setup(t, telemetry.Options{},
			refusal("internal"), refusal("internal"), refusal("invalidArgument"), ok, refusal("invalidArgument"))
		ctx := t.Context()
		s := tel.Session("")
		s.Call(acme, "search", telemetry.CallResult{OK: true})
		s.End(ctx)
		pl := &plan.Plan{Plugin: "acme", Seq: 42, InstallID: "inst_a", Servers: map[string]plan.Server{"acme": {}}}
		if err := tel.ReportInstallEvery(ctx, pl, telemetry.ServerOutcome{Outcome: reports.OutcomeInstalled}); err != nil {
			t.Fatal(err)
		}
		// Both fail, and wait out their backoff.
		_ = tel.Tick(ctx)
		_ = tel.Tick(ctx)
		if len(p.sent) != 2 {
			t.Fatalf("sent %d, want 2", len(p.sent))
		}
		// The session is refused while its install's report still waits, so it's kept: Prong takes it once the
		// install is reported.
		time.Sleep(5 * time.Second)
		_ = tel.Tick(ctx)
		if store.Len() != 1 || len(*events) != 0 {
			t.Fatalf("%d queued, events %+v %+v", store.Len(), *events, p.sent)
		}
		// With nothing waiting, a refusal is final.
		time.Sleep(10 * time.Second)
		_ = tel.Tick(ctx)
		if store.Len() != 0 || len(*events) != 1 || (*events)[0].Name != "session_report_refused" {
			t.Fatalf("%d queued, events %+v", store.Len(), *events)
		}
		// Each try sent the same report, under the same session id, which Prong takes once.
		got := p.sessions()
		if len(got) != 3 || !reflect.DeepEqual(got[0], got[1]) || !reflect.DeepEqual(got[0], got[2]) {
			t.Errorf("%+v", got)
		}
	})
}

func TestInstallRequest(t *testing.T) {
	p := &plan.Plan{Plugin: "acme", Seq: 42, InstallID: "inst_a", Servers: map[string]plan.Server{"api": {}, "files": {}}}
	r, err := telemetry.InstallRequest(p, map[string]telemetry.ServerOutcome{
		"api": {Outcome: reports.OutcomeInstalled}, "files": {Outcome: reports.OutcomeUnreachable}})
	want := []reports.Outcome{{Server: "api", Outcome: reports.OutcomeInstalled},
		{Server: "files", Outcome: reports.OutcomeUnreachable, Reason: reports.ReasonOther}}
	if err != nil || r.InstallID != "inst_a" || r.Name != "acme" || r.Seq != 42 || !reflect.DeepEqual(r.Outcomes, want) {
		t.Errorf("by server: %+v, %v", r, err)
	}
	r, _ = telemetry.InstallRequestEvery(&plan.Plan{Plugin: "acme", Seq: 42, InstallID: "inst_a"},
		telemetry.ServerOutcome{Outcome: reports.OutcomeInstalled})
	if !reflect.DeepEqual(r.Outcomes, []reports.Outcome{{Outcome: reports.OutcomeInstalled}}) {
		t.Errorf("no servers: %+v", r.Outcomes)
	}
	if _, err := telemetry.InstallRequest(p, map[string]telemetry.ServerOutcome{"other": {}}); err == nil {
		t.Error("an outcome for a server the plan doesn't have")
	}
	if got := telemetry.ConnectOutcome(fmt.Errorf("connecting: %w", context.DeadlineExceeded), -1); got.Reason != reports.ReasonTimeout {
		t.Errorf("ConnectOutcome after a deadline: %+v", got)
	}
}

func TestReportsCarryTheUsersHashAndLatencyBuckets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		salt := telemetry.NewUserSalt()
		tel, p, _, _ := setup(t, telemetry.Options{UserSalt: salt})
		ctx := t.Context()
		jane := acme
		jane.User = "jane@example.com"
		hash, _ := telemetry.UserHash(salt, jane.User)
		pl := &plan.Plan{Plugin: "acme", Seq: 42, InstallID: "inst_a", Servers: map[string]plan.Server{"acme": {}}}
		err := tel.ReportInstallEveryFor(ctx, pl, jane.User, telemetry.ServerOutcome{Outcome: reports.OutcomeInstalled})
		if err != nil {
			t.Fatal(err)
		}
		_ = call(ctx, tel.Instrument(fakeMCP{}, jane, "c1"), "search", "ok")
		s := tel.Session("c1")
		s.Call(jane, "search", telemetry.CallResult{OK: true, Latency: 3 * time.Second})
		s.Call(jane, "search", telemetry.CallResult{OK: true})
		s.End(ctx)
		_ = tel.Tick(ctx)

		got := p.sessions()
		if len(got) != 1 || got[0].User != hash {
			t.Fatalf("%+v, want user %q", got, hash)
		}
		if want := []int{1, 0, 0, 0, 0, 1, 0, 0, 0, 0}; !slices.Equal(got[0].Calls[0].LatencyBuckets, want) {
			t.Errorf("buckets %v, want %v", got[0].Calls[0].LatencyBuckets, want)
		}
		var install reports.InstallRequest
		for _, s := range p.sent {
			if s.method == "reports.Install" {
				_ = json.Unmarshal([]byte(s.body), &install)
			}
			if strings.Contains(s.body, "jane") {
				t.Errorf("%s sent the raw user id", s.method)
			}
		}
		if install.User != hash {
			t.Errorf("install's user %q, want %q", install.User, hash)
		}
	})
}

// The vectors Prong's docs and the other clients' are tested with, so every agent hashes a user alike.
func TestUserHashVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/userhash.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Hashes  []struct{ Salt, UserID, User string }
		Refused []struct{ Salt, UserID string }
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors.Hashes {
		if got, err := telemetry.UserHash(v.Salt, v.UserID); err != nil || got != v.User {
			t.Errorf("UserHash(%q, %q) = %q, %v; want %q", v.Salt, v.UserID, got, err, v.User)
		}
	}
	for _, v := range vectors.Refused {
		if got, err := telemetry.UserHash(v.Salt, v.UserID); err == nil {
			t.Errorf("UserHash(%q, %q) = %q, want an error", v.Salt, v.UserID, got)
		}
	}
}

func TestLatencyBucketVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/latency.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		BoundsMs []int64
		Buckets  []struct {
			Ms     float64
			Bucket int
		}
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vectors.BoundsMs, telemetry.LatencyBoundsMs[:]) {
		t.Errorf("bounds %v, want %v", telemetry.LatencyBoundsMs, vectors.BoundsMs)
	}
	for _, v := range vectors.Buckets {
		if got := telemetry.LatencyBucket(time.Duration(v.Ms * float64(time.Millisecond))); got != v.Bucket {
			t.Errorf("%vms in bucket %d, want %d", v.Ms, got, v.Bucket)
		}
	}
}
