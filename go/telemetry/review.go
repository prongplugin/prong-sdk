package telemetry

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prongplugin/prong-sdk/go/reports"
)

// Judgements is the model's answer to the rubric, in JudgementSchema's shape: unmarshal its JSON into one.
type Judgements struct {
	Plugins []PluginJudgement `json:"plugins"`
}

// PluginJudgement is the model's judgement of one plugin.
type PluginJudgement struct {
	Name      string                 `json:"name"`
	Outcome   reports.SessionOutcome `json:"outcome"`
	Missing   string                 `json:"missing"`
	Stars     int                    `json:"stars"`
	Tools     []reports.ToolStars    `json:"tools"`
	Review    string                 `json:"review"`
	Narrative string                 `json:"narrative"`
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

// Prompt is the rubric with the host's counts after it, for your model, with JudgementSchema.
func (s EndedSession) Prompt() string { return s.prompt }

const (
	maxReview    = 200
	maxMissing   = 200
	maxNarrative = 2000
)

func (t *tally) plugins() []PluginUse {
	out := make([]PluginUse, 0, len(t.order))
	for _, name := range t.order {
		out = append(out, t.used[name].use)
	}
	return out
}

// prompt is the rubric with the host's counts after it.
func (t *tally) prompt() string {
	var b strings.Builder
	b.WriteString(Rubric + "\n## The plugins\n\n")
	for _, name := range t.order {
		u := t.used[name]
		fmt.Fprintf(&b, "- %s (release %d)", u.use.Name, u.use.Seq)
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
			Narrative: text(j.Narrative, maxNarrative)}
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
						Stars: ts.Stars})
				}
			}
		}
		out = append(out, r)
	}
	return out
}
