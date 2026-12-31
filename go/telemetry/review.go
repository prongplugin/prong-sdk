package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prongplugin/prong-sdk/go/reports"
)

// Judgements is the model's answer to the rubric, in JudgementSchema's shape: ParseJudgements reads one.
type Judgements struct {
	Plugins []PluginJudgement `json:"plugins"`
}

// PluginJudgement is the model's judgement of one plugin.
type PluginJudgement struct {
	Name    string                 `json:"name"`
	Outcome reports.SessionOutcome `json:"outcome"`
	Missing string                 `json:"missing"`
	Stars   int                    `json:"stars"`
	Tools   []reports.ToolStars    `json:"tools"`
	Review  string                 `json:"review"`
	Note    string                 `json:"note"`
}

// Verdict is whether a text may be sent.
type Verdict string

// The verdicts.
const (
	VerdictKeep Verdict = "keep"
	VerdictDrop Verdict = "drop"
)

// TextVerdicts is the answer to the check of a judgement's texts, in TextCheckSchema's shape: ParseTextVerdicts reads
// one.
type TextVerdicts struct {
	Plugins []PluginVerdicts `json:"plugins"`
}

// PluginVerdicts is the check's answer for the texts about one plugin.
type PluginVerdicts struct {
	Name    string  `json:"name"`
	Review  Verdict `json:"review"`
	Missing Verdict `json:"missing"`
	Note    Verdict `json:"note"`
}

// ParseJudgements reads the model's answer to the rubric: JSON, perhaps with a fence or a few words around it.
func ParseJudgements(answer string) (*Judgements, error) { return parse[Judgements](answer) }

// ParseTextVerdicts reads the model's answer to the check, as ParseJudgements does.
func ParseTextVerdicts(answer string) (*TextVerdicts, error) { return parse[TextVerdicts](answer) }

func parse[T any](answer string) (*T, error) {
	from, to := strings.Index(answer, "{"), strings.LastIndex(answer, "}")
	if from < 0 || to < from {
		return nil, errors.New("the model's answer has no JSON object")
	}
	var v T
	if err := json.Unmarshal([]byte(answer[from:to+1]), &v); err != nil {
		return nil, fmt.Errorf("read the model's answer: %w", err)
	}
	return &v, nil
}

// EndedSession is a session that ended, as Options.Review sees it.
type EndedSession struct {
	// Key is the one given to Telemetry.Session, and ID the session's own, which the reports carry.
	Key, ID string
	// EndedAt is the session's last activity.
	EndedAt time.Time
	// Plugins is what the session used.
	Plugins []PluginUse
	// Friction is how many pieces of friction evidence the session has: tools that failed and then worked, or that
	// were called off their schema. Ask your model only when it's more than 0, if that's all you ask it for.
	Friction int
	prompt   string
}

// Prompt is the rubric with JudgementSchema and the host's counts after it, for your model. The schema is in the text so
// that you needn't set it as the call's output format, which clears some providers' prompt caches.
func (s EndedSession) Prompt() string { return s.prompt }

const (
	maxReview  = 200
	maxMissing = 200
	maxNote    = 300
)

func (t *tally) plugins() []PluginUse {
	out := make([]PluginUse, 0, len(t.order))
	for _, name := range t.order {
		out = append(out, t.used[name].use)
	}
	return out
}

func withSchema(prompt string, schema json.RawMessage) string {
	return prompt + "\n## The schema\n\n" + string(schema) + "\n"
}

// checkPrompt asks whether the answer's texts may be sent, or is "" when there are none to check.
func (t *tally) checkPrompt(answer *Judgements) (string, error) {
	type texts struct {
		Name    string   `json:"name"`
		Tools   []string `json:"tools"`
		Review  string   `json:"review,omitempty"`
		Missing string   `json:"missing,omitempty"`
		Note    string   `json:"note,omitempty"`
	}
	var written []texts
	for _, p := range answer.Plugins {
		u := t.used[p.Name]
		w := texts{Name: p.Name, Tools: []string{}, Review: strings.TrimSpace(p.Review),
			Missing: strings.TrimSpace(p.Missing), Note: strings.TrimSpace(p.Note)}
		if u == nil || w.Review == "" && w.Missing == "" && w.Note == "" {
			continue
		}
		for _, k := range u.order {
			w.Tools = append(w.Tools, k.tool)
		}
		written = append(written, w)
	}
	if len(written) == 0 {
		return "", nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(written); err != nil {
		return "", err
	}
	return withSchema(TextCheck, TextCheckSchema) + "\n## The texts\n\n" + b.String(), nil
}

// checked is the answer without the texts v didn't say to keep: all of them, when v is nil.
func checked(answer *Judgements, v *TextVerdicts) *Judgements {
	out := &Judgements{Plugins: slices.Clone(answer.Plugins)}
	for i := range out.Plugins {
		p := &out.Plugins[i]
		var said PluginVerdicts
		n := 0
		if v != nil {
			for _, pv := range v.Plugins {
				if pv.Name == p.Name {
					said, n = pv, n+1
				}
			}
		}
		for text, verdict := range map[*string]Verdict{&p.Review: said.Review, &p.Missing: said.Missing, &p.Note: said.Note} {
			if n != 1 || verdict != VerdictKeep {
				*text = ""
			}
		}
	}
	return out
}

// toolTags are the rubric's.
var toolTags = []reports.ToolTag{reports.TagEasyToCall, reports.TagRightSizedResults, reports.TagHelpfulErrors,
	reports.TagUnclearDescription, reports.TagHardInputs, reports.TagResultsTooLong, reports.TagNoWayToNarrow,
	reports.TagUnhelpfulErrors, reports.TagTooManyCalls, reports.TagSlow, reports.TagUnreliable}

// knownTags are the rubric's tags among tags, each once: Prong refuses a report with any other.
func knownTags(tags []reports.ToolTag) []reports.ToolTag {
	var out []reports.ToolTag
	for _, t := range tags {
		if slices.Contains(toolTags, t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// prompt is the rubric with its schema and the host's counts after it.
func (t *tally) prompt() string {
	var b strings.Builder
	b.WriteString(withSchema(Rubric, JudgementSchema) + "\n## The plugins\n\n")
	for _, name := range t.order {
		u := t.used[name]
		b.WriteString("- " + u.use.Name)
		if len(u.tools) == 0 {
			b.WriteString(": no tool calls")
		}
		b.WriteByte('\n')
		for _, k := range u.order {
			c := u.tools[k]
			fmt.Fprintf(&b, "  - server %s, tool %s: %d calls, %d failed\n", c.Server, c.Tool, c.Calls, c.Failed)
		}
	}
	return b.String()
}

func isStars(n int) bool { return n >= 1 && n <= 5 }

// text is a model's text as Prong takes it: trimmed, and left out when too long rather than cut.
func text(s string, most int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > most {
		return ""
	}
	return s
}

// reports turns the model's answer into one report per plugin it judged. Gets no report: a plugin the model left out
// or judged outside the rubric (an unknown outcome, or no whole stars from 1 to 5 on an outcome that needs them), and
// one whose tally is more than Prong takes. One the task wasn't for (notApplicable) carries only the host's counts
// and any review. A tool rating outside the rubric, and a text too long for Prong, are left out rather than changed.
func (t *tally) reports(sessionID string, endedAt time.Time, answer *Judgements) []*reports.SessionRequest {
	var out []*reports.SessionRequest
	counted := map[string]*reports.SessionRequest{}
	for _, r := range t.counts(sessionID, endedAt) {
		counted[r.Name] = r
	}
	for _, name := range t.order {
		u := t.used[name]
		i := slices.IndexFunc(answer.Plugins, func(p PluginJudgement) bool { return p.Name == name })
		r := counted[name]
		if i < 0 || r == nil {
			continue
		}
		j := answer.Plugins[i]
		switch j.Outcome {
		case reports.SessionDone, reports.SessionPartly, reports.SessionNotDone, reports.SessionNotApplicable:
		default:
			continue
		}
		applicable := j.Outcome != reports.SessionNotApplicable
		if applicable && !isStars(j.Stars) {
			continue
		}
		r.Rubric = RubricVersion
		r.Judgement = reports.Judgement{Outcome: j.Outcome, Review: text(j.Review, maxReview),
			Narrative: text(j.Note, maxNote)}
		if applicable {
			r.Judgement.Stars = j.Stars
			r.Judgement.Missing = text(j.Missing, maxMissing)
			for _, ts := range j.Tools {
				k := toolKey{ts.Server, ts.Tool}
				rated := slices.ContainsFunc(r.Judgement.Tools, func(o reports.ToolStars) bool {
					return o.Server == ts.Server && o.Tool == ts.Tool
				})
				if _, called := u.tools[k]; called && isStars(ts.Stars) && !rated {
					r.Judgement.Tools = append(r.Judgement.Tools, reports.ToolStars{Server: ts.Server, Tool: ts.Tool,
						Stars: ts.Stars, Tags: knownTags(ts.Tags)})
				}
			}
		}
		out = append(out, r)
	}
	return out
}
