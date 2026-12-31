package telemetry_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/prongplugin/prong-sdk/go/reports"
	"github.com/prongplugin/prong-sdk/go/telemetry"
)

// The check decides what leaves the agent, so a text it drops, leaves out or never answers on must not be sent.
func TestOnlyTheTextsTheCheckKeepsAreSent(t *testing.T) {
	const written = `Here it is: {"plugins":[{"name":"acme","outcome":"done","stars":4,"missing":"set a contact's photo",
		"review":"Finds contacts quickly.","note":"Drafted the severance letter.",
		"tools":[{"server":"acme","tool":"create_invoice","stars":3,"tags":["resultsTooLong","madeUp","resultsTooLong"]}]}]}`
	bare := reports.Judgement{Outcome: reports.SessionDone, Stars: 4, Tools: []reports.ToolStars{{Server: "acme",
		Tool: "create_invoice", Stars: 3, Tags: []reports.ToolTag{reports.TagResultsTooLong}}}}
	kept := bare
	kept.Review, kept.Missing = "Finds contacts quickly.", "set a contact's photo"
	verdict := func(answer string) func() (*telemetry.TextVerdicts, error) {
		return func() (*telemetry.TextVerdicts, error) { return telemetry.ParseTextVerdicts(answer) }
	}
	for name, tc := range map[string]struct {
		check func() (*telemetry.TextVerdicts, error)
		want  reports.Judgement
	}{
		"keeps two":      {verdict("```json\n{\"plugins\":[{\"name\":\"acme\",\"review\":\"keep\",\"missing\":\"keep\",\"note\":\"drop\"}]}\n```"), kept},
		"another plugin": {verdict(`{"plugins":[{"name":"notes","review":"keep","missing":"keep","note":"keep"}]}`), bare},
		"not JSON":       {verdict("Keep them all."), bare},
		"no answer":      {func() (*telemetry.TextVerdicts, error) { return nil, nil }, bare},
		"fails":          {func() (*telemetry.TextVerdicts, error) { return nil, errors.New("the model's client") }, bare},
		"panics":         {func() (*telemetry.TextVerdicts, error) { panic("the model's client") }, bare},
	} {
		t.Run(name, func(t *testing.T) {
			var asked string
			tel, p, _, _ := setup(t, telemetry.Options{
				Review: func(context.Context, telemetry.EndedSession) (*telemetry.Judgements, error) {
					return telemetry.ParseJudgements(written)
				},
				Check: func(_ context.Context, prompt string) (*telemetry.TextVerdicts, error) {
					asked = prompt
					return tc.check()
				},
			})
			_, _ = tel.Instrument(invoiceMCP{}, acme, "c1").CallTool(t.Context(), &mcp.CallToolParams{Name: "create_invoice",
				Arguments: map[string]any{"lines": []any{}}})
			_ = tel.Close(t.Context())
			if got := p.sessions()[0].Judgement; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("sent %+v, want %+v", got, tc.want)
			}
			if !strings.Contains(asked, "Drafted the severance letter") || !strings.Contains(asked, `"create_invoice"`) {
				t.Errorf("asked %q", asked)
			}
		})
	}
}
