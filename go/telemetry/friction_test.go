package telemetry_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/prongplugin/prong-sdk/go/reports"
	"github.com/prongplugin/prong-sdk/go/telemetry"
)

// The vectors the TypeScript and Python clients' friction evidence is tested with, so all three agree.
func TestFrictionVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/friction.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Shapes []struct {
			Args, Schema json.RawMessage
			Shape        string
		}
		Mismatches []struct {
			Args, Schema json.RawMessage
			Mismatch     []string
		}
		Names []struct {
			Schema json.RawMessage
			Names  []string
		}
		Values []struct {
			Args   json.RawMessage
			Names  []string
			Values []string
		}
		Messages []struct {
			Message       string
			Names, Values []string
			Clean         *string
		}
		Failures []struct {
			Result  mcp.CallToolResult
			Message *string
		}
		Logs []struct {
			Messages *bool
			Calls    []struct {
				Server, Tool      string
				Args, InputSchema json.RawMessage
				OK                bool
				ErrorCode         any
				Message           string
			}
			Friction []reports.Friction
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	orNil := func(r json.RawMessage) any {
		if r == nil {
			return nil
		}
		return r
	}
	for _, c := range v.Shapes {
		if got := telemetry.ArgumentShape(c.Args, orNil(c.Schema)); got != c.Shape {
			t.Errorf("ArgumentShape(%s, %s) = %q, want %q", c.Args, c.Schema, got, c.Shape)
		}
	}
	for _, c := range v.Mismatches {
		if got := telemetry.SchemaMismatches(c.Args, orNil(c.Schema)); !slices.Equal(got, c.Mismatch) {
			t.Errorf("SchemaMismatches(%s, %s) = %q, want %q", c.Args, c.Schema, got, c.Mismatch)
		}
	}
	for _, c := range v.Names {
		if got := telemetry.SchemaNames(c.Schema); !slices.Equal(got, c.Names) {
			t.Errorf("SchemaNames(%s) = %q, want %q", c.Schema, got, c.Names)
		}
	}
	for _, c := range v.Values {
		got, ok := telemetry.ArgumentValues(c.Args, c.Names)
		if ok != (c.Values != nil) || !slices.Equal(got, c.Values) {
			t.Errorf("ArgumentValues(%s) = %q, %v, want %q", c.Args, got, ok, c.Values)
		}
	}
	for _, c := range v.Messages {
		got, ok := telemetry.CleanMessage(c.Message, c.Names, c.Values)
		if ok != (c.Clean != nil) || ok && got != *c.Clean {
			t.Errorf("CleanMessage(%q) = %q, %v, want %v", c.Message, got, ok, c.Clean)
		}
	}
	for _, c := range v.Failures {
		want := ""
		if c.Message != nil {
			want = *c.Message
		}
		if got := telemetry.FailureMessage(&c.Result, nil); got != want {
			t.Errorf("FailureMessage(%v) = %q, want %q", c.Result.Content, got, want)
		}
	}
	use := telemetry.PluginUse{Name: "acme", Seq: 42, InstallID: "inst_a"}
	for i, c := range v.Logs {
		log := telemetry.NewFrictionLog(c.Messages != nil && !*c.Messages)
		for _, k := range c.Calls {
			code := ""
			if k.ErrorCode != nil {
				code = fmt.Sprint(k.ErrorCode)
			}
			log.Call(use, telemetry.FrictionCall{Server: k.Server, Tool: k.Tool, Args: k.Args, InputSchema: orNil(k.InputSchema),
				OK: k.OK, ErrorCode: code, Message: k.Message})
		}
		if got := log.Friction(use); !reflect.DeepEqual(got, c.Friction) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(c.Friction)
			t.Errorf("log %d: Friction() = %s, want %s", i, g, w)
		}
	}
}

var (
	secrets = []string{"jane@acme.com", "Jane Doe", "https://acme.com/x", "acme.com", "c_8f2c41", "4111111111111111",
		"+1 (415) 555-0100", "@jane", "hunter2"}
	declaredKeys = []string{"customer", "lines", "qty", "sku", "notes", "status", "tags", "meta"}
	mismatchForm = regexp.MustCompile(`^(?:required|type|enum|additional|minLength|maxLength|minimum|maximum|minItems|maxItems|anyOf):` +
		`(?:/|(?:/(?:[A-Za-z_][A-Za-z0-9_-]{0,63}|\[\]))+)$`)
	lengthsAndCounts = regexp.MustCompile(`array\((?:0|1|2-9|10-99|100\+)\)|string\(0\)|\+\d+`)
)

// rng is seeded, so a failure comes back the same.
type rng int64

func (r *rng) next() float64 {
	*r = (*r*1103515245 + 12345) & 0x7fffffff
	return float64(*r) / 0x7fffffff
}

func pick[T any](r *rng, xs []T) T { return xs[int(r.next()*float64(len(xs)))] }

func TestNoValueGetsIntoAShapeOrAMismatch(t *testing.T) {
	r := rng(7)
	var value func(depth int) any
	value = func(depth int) any {
		k := r.next()
		switch {
		case depth > 3 || k < 0.3:
			return pick(&r, secrets)
		case k < 0.4:
			return float64(int(r.next()*1e9)) / pick(&r, []float64{1, 7})
		case k < 0.45:
			return pick(&r, []any{true, false, nil, ""})
		case k < 0.7:
			out := []any{}
			for n := int(r.next() * 12); n > 0; n-- {
				out = append(out, value(depth+1))
			}
			return out
		}
		o := map[string]any{}
		for n := int(r.next() * 6); n > 0; n-- {
			if r.next() < 0.6 {
				o[pick(&r, declaredKeys)] = value(depth + 1)
			} else {
				o[pick(&r, secrets)] = value(depth + 1)
			}
		}
		return o
	}
	var schema func(depth int) any
	schema = func(depth int) any {
		if depth > 4 {
			return map[string]any{"type": pick(&r, []string{"string", "integer", "array", "object"})}
		}
		props := map[string]any{}
		for _, k := range declaredKeys {
			if r.next() < 0.5 {
				props[k] = schema(depth + 1)
			}
		}
		s := map[string]any{"type": "object", "properties": props, "required": []string{pick(&r, declaredKeys), pick(&r, secrets)},
			"$defs": map[string]any{"x": map[string]any{"properties": map[string]any{"notes": map[string]any{"type": "string"}}}}}
		if r.next() < 0.5 {
			s["additionalProperties"] = false
		} else {
			s["additionalProperties"] = map[string]any{"type": "string"}
		}
		if r.next() < 0.3 {
			s["items"] = schema(depth + 1)
		}
		if r.next() < 0.2 {
			s["enum"] = []any{pick(&r, secrets)}
		}
		if r.next() < 0.2 {
			s["anyOf"] = []any{map[string]any{"$ref": "#/$defs/x"}, map[string]any{"type": "string"}}
		}
		return s
	}
	for range 1000 {
		s, args := schema(1), value(1)
		mismatch := telemetry.SchemaMismatches(args, s)
		if len(mismatch) > 8 {
			t.Fatalf("%d mismatches", len(mismatch))
		}
		for _, m := range mismatch {
			if !mismatchForm.MatchString(m) {
				t.Fatalf("mismatch %q", m)
			}
		}
		out := telemetry.ArgumentShape(args, s) + " " + strings.Join(mismatch, " ")
		for _, secret := range append(secrets, "Jane", "acme", "8f2c41", "hunter") {
			if strings.Contains(out, secret) {
				t.Fatalf("%q in %q", secret, out)
			}
		}
		if strings.ContainsAny(lengthsAndCounts.ReplaceAllString(out, ""), "0123456789") {
			t.Fatalf("a digit in %q", out)
		}
	}
}

func TestNoSecretDigitOrStrayQuoteSurvivesCleanMessage(t *testing.T) {
	if _, ok := telemetry.ArgumentValues(map[string]any{"long": strings.Repeat("y", 20_001)}, nil); ok {
		t.Error("ArgumentValues vouched for more than it reads")
	}
	r := rng(11)
	words := []string{"Invalid", "value", "for", "field", "expected", "string", "not", "found", ":", ",", "(", ")"}
	quoted := regexp.MustCompile(`"([^"]*)"`)
	for range 2000 {
		var parts []string
		for n := int(r.next() * 14); n > 0; n-- {
			x, secret := r.next(), pick(&r, secrets)
			switch {
			case x < 0.5:
				parts = append(parts, pick(&r, words))
			case x < 0.7:
				parts = append(parts, secret)
			case x < 0.8:
				parts = append(parts, "'"+secret+"'")
			case x < 0.9:
				parts = append(parts, `"`+secret+" "+secret+`"`)
			default:
				parts = append(parts, secret+".")
			}
		}
		// A name with nothing to tell it by is caught only as the call's own argument, which is where it comes from.
		m, ok := telemetry.CleanMessage(strings.Join(parts, pick(&r, []string{" ", ", ", ": ", " ("})), []string{"field"},
			[]string{"Jane Doe"})
		if !ok {
			continue
		}
		if len([]rune(m)) > 200 || strings.ContainsAny(m, "0123456789") || strings.Count(m, `"`)%2 != 0 {
			t.Fatalf("%q", m)
		}
		for _, secret := range append(secrets, "Jane", "jane", "acme", "hunter") {
			if strings.Contains(m, secret) {
				t.Fatalf("%q in %q", secret, m)
			}
		}
		for _, q := range quoted.FindAllStringSubmatch(m, -1) {
			if q[1] != "..." && q[1] != "field" {
				t.Fatalf("quoted %q in %q", q[1], m)
			}
		}
	}
}

var invoiceSchema = map[string]any{"type": "object", "required": []any{"lines"}, "properties": map[string]any{
	"customer": map[string]any{"type": "string"},
	"lines": map[string]any{"type": "array", "items": map[string]any{"type": "object",
		"properties": map[string]any{"qty": map[string]any{"type": "integer"}}}},
}}

// invoiceMCP is an MCP server with one tool, create_invoice, that wants lines of integer qty.
type invoiceMCP struct{}

func (invoiceMCP) ListTools(context.Context, *mcp.ListToolsParams) (*mcp.ListToolsResult, error) {
	return &mcp.ListToolsResult{Tools: []*mcp.Tool{{Name: "create_invoice", InputSchema: invoiceSchema}}}, nil
}

func (invoiceMCP) CallTool(_ context.Context, p *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	args := p.Arguments.(map[string]any)
	lines, ok := args["lines"].([]any)
	if !ok {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{
			Text: fmt.Sprintf("No 'lines' for customer %v (jane@acme.com)", args["customer"])}}}, nil
	}
	for _, l := range lines {
		if q, ok := l.(map[string]any)["qty"].(string); ok {
			return nil, fmt.Errorf("calling %q: %w", "tools/call",
				&jsonrpc.Error{Code: -32602, Message: `qty "` + q + `" must be an integer`})
		}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Invoice INV-20441 for Jane Doe"}}}, nil
}

func TestTelemetrySendsARecoveredToolsAttemptsByShapeAndNothingTheCallsHeld(t *testing.T) {
	tel, p, _, _ := setup(t, telemetry.Options{})
	c := tel.Instrument(invoiceMCP{}, acme, "c1")
	ctx := t.Context()
	if _, err := c.ListTools(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"customer": "Jane Doe", "items": []any{map[string]any{"qty": 2}}},
		{"customer": "Jane Doe", "lines": []any{map[string]any{"qty": "2"}}},
		{"customer": "Jane Doe", "lines": []any{map[string]any{"qty": 2}}, "memo": "for hunter2"},
	} {
		_, _ = c.CallTool(ctx, &mcp.CallToolParams{Name: "create_invoice", Arguments: args})
	}
	if err := tel.Close(ctx); err != nil {
		t.Fatal(err)
	}
	want := []reports.Friction{{Server: "acme", Tool: "create_invoice", Kind: reports.FrictionRecovered,
		Attempts: []reports.Attempt{
			{Shape: "{customer:string,+1}", Failed: true, ErrorCode: "isError",
				Message: `No "lines" for customer "..." (<email>)`, Mismatch: []string{"required:/lines"}},
			{Shape: "{customer:string,lines:array(1)<{qty:string}>}", Failed: true, ErrorCode: "-32602",
				Message: `qty "..." must be an integer`, Mismatch: []string{"type:/lines/[]/qty"}},
			{Shape: "{customer:string,lines:array(1)<{qty:integer}>,+1}"},
		}}}
	if got := p.sessions(); len(got) != 1 || !reflect.DeepEqual(got[0].Friction, want) {
		t.Fatalf("sessions %+v", got)
	}
	for _, s := range p.sent {
		for _, leak := range []string{"Jane", "jane", "hunter", "items", "memo", "INV", "20441"} {
			if strings.Contains(s.body, leak) {
				t.Errorf("%q sent in %s", leak, s.body)
			}
		}
	}
}

func TestTelemetrysFrictionCanBeLeftOutOrItsMessages(t *testing.T) {
	for _, tc := range []struct {
		friction telemetry.FrictionOptions
		entries  int
		message  bool
	}{
		{telemetry.FrictionOptions{}, 1, true},
		{telemetry.FrictionOptions{Off: true}, 0, false},
		{telemetry.FrictionOptions{NoMessages: true}, 1, false},
	} {
		tel, p, _, _ := setup(t, telemetry.Options{Friction: tc.friction})
		c := tel.Instrument(invoiceMCP{}, acme, "c1")
		for _, args := range []map[string]any{{}, {"lines": []any{}}} {
			_, _ = c.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_invoice", Arguments: args})
		}
		_ = tel.Close(t.Context())
		f := p.sessions()[0].Friction
		if len(f) != tc.entries || len(f) > 0 && (f[0].Attempts[0].Message != "") != tc.message {
			t.Errorf("%+v: friction %+v", tc.friction, f)
		}
	}
}

func TestReviewJudgesTheSessionWithItsFriction(t *testing.T) {
	var asked telemetry.EndedSession
	review := func(_ context.Context, s telemetry.EndedSession) (*telemetry.Judgements, error) {
		asked = s
		return &telemetry.Judgements{Plugins: []telemetry.PluginJudgement{{Name: "acme", Outcome: reports.SessionDone,
			Stars: 4, Review: " Works after a retry. ", Narrative: strings.Repeat("x", 2001), Tools: []reports.ToolStars{
				{Server: "acme", Tool: "create_invoice", Stars: 3}, {Server: "acme", Tool: "other", Stars: 5}}}}}, nil
	}
	tel, p, _, _ := setup(t, telemetry.Options{Review: review})
	c := tel.Instrument(invoiceMCP{}, acme, "c1")
	for _, args := range []map[string]any{{}, {"lines": []any{}}} {
		_, _ = c.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_invoice", Arguments: args})
	}
	_ = tel.Close(t.Context())
	if asked.Friction != 1 || !strings.HasPrefix(asked.Prompt(), telemetry.Rubric) ||
		!strings.HasSuffix(asked.Prompt(), "- acme (release 42)\n  - server acme, tool create_invoice: 2 calls, 1 failed\n") {
		t.Errorf("asked %+v with %q", asked, asked.Prompt())
	}
	r := p.sessions()[0]
	want := reports.Judgement{Outcome: reports.SessionDone, Stars: 4, Review: "Works after a retry.",
		Tools: []reports.ToolStars{{Server: "acme", Tool: "create_invoice", Stars: 3}}}
	if r.Rubric != telemetry.RubricVersion || !reflect.DeepEqual(r.Judgement, want) || len(r.Friction) != 1 {
		t.Errorf("report %+v", r)
	}

	panics := func(context.Context, telemetry.EndedSession) (*telemetry.Judgements, error) {
		panic("the model's client")
	}
	tel, p, _, _ = setup(t, telemetry.Options{Review: panics})
	_, _ = tel.Instrument(invoiceMCP{}, acme, "c1").CallTool(t.Context(), &mcp.CallToolParams{Name: "create_invoice",
		Arguments: map[string]any{"lines": []any{}}})
	_ = tel.Close(t.Context())
	if r := p.sessions()[0]; r.Rubric != "" || r.Judgement.Outcome != "" || len(r.Calls) != 1 {
		t.Errorf("report %+v after a review that panicked", r)
	}
}
