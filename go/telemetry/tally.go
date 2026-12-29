package telemetry

import (
	"regexp"
	"slices"
	"time"

	"github.com/prongplugin/prong-sdk/go/reports"
)

// What Prong takes in one report: more tools, or more calls to one, and the plugin gets no report.
const (
	MaxTools     = 64
	MaxToolCalls = 10000
)

const (
	maxCodes = 8
	// The most Prong takes per call: a bigger result counts as this much.
	maxResultBytes = 128 << 20
	// The longest Prong takes per call: a slower one counts as this long.
	maxLatency = time.Hour
)

var code = regexp.MustCompile(`^-?[A-Za-z0-9][A-Za-z0-9._:/-]*$`)

// LatencyBoundsMs are the upper bounds, in milliseconds, of the first nine of a tool's latency buckets; the tenth
// holds the slower calls.
var LatencyBoundsMs = [...]int64{100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000}

// LatencyBucket is the index of the bucket a call that took d counts in: the first whose bound d is at most, else 9.
func LatencyBucket(d time.Duration) int {
	for i, b := range LatencyBoundsMs {
		if d <= time.Duration(b)*time.Millisecond {
			return i
		}
	}
	return len(LatencyBoundsMs)
}

// PluginUse is a plugin installed through Prong, as the host knows it: the plan's name, release and installId, and
// who it was installed for.
type PluginUse struct {
	Name      string
	Seq       int
	InstallID string
	// User is your agent's own stable id for the user the plugin was installed for. Telemetry sends only its hash
	// under Options.UserSalt (see UserHash), never the id. Give it to count people across reinstalls and devices;
	// without it each install counts as a user of its own.
	User string
}

// sameInstall says a and b are the same install, whoever they name as its user.
func sameInstall(a, b PluginUse) bool {
	a.User, b.User = "", ""
	return a == b
}

// CallResult is how one tool call came back. OK is false for a protocol error or a result with isError.
type CallResult struct {
	OK bool
	// ErrorCode is the error's code (a JSON-RPC code, an OAuth error, "timeout"), never its message.
	ErrorCode string
	// ResultBytes is the result's size as the server sent it, in bytes of UTF-8 JSON, before the host cut it down for
	// the model: how much the call pulls into an agent's context. 0 for a call with no result, such as a protocol
	// error.
	ResultBytes int64
	// Latency is how long the call took, from sending it to its answer. 0 if you don't time calls.
	Latency time.Duration
}

type toolKey struct{ server, tool string }

type used struct {
	use   PluginUse
	tools map[toolKey]*reports.ToolCalls
	order []toolKey
}

// tally counts one session's calls to Prong plugins' tools, as the host makes them. A plugin is one install in a
// session: if its install changes partway (reinstalled, or updated to a new release), it keeps only the calls to the
// latest.
type tally struct {
	used  map[string]*used
	order []string
}

func (t *tally) entry(use PluginUse) *used {
	if u := t.used[use.Name]; u != nil && sameInstall(u.use, use) {
		if use.User != "" {
			u.use.User = use.User
		}
		return u
	}
	if t.used == nil {
		t.used = map[string]*used{}
	}
	if _, ok := t.used[use.Name]; !ok {
		t.order = append(t.order, use.Name)
	}
	u := &used{use: use, tools: map[toolKey]*reports.ToolCalls{}}
	t.used[use.Name] = u
	return u
}

func (t *tally) call(use PluginUse, server, tool string, r CallResult) {
	u := t.entry(use)
	k := toolKey{server, tool}
	c := u.tools[k]
	if c == nil {
		c = &reports.ToolCalls{Server: server, Tool: tool}
		u.tools[k] = c
		u.order = append(u.order, k)
	}
	c.Calls++
	if r.ResultBytes > 0 {
		c.ResultBytes += min(r.ResultBytes, maxResultBytes)
	}
	if r.Latency > 0 {
		c.LatencyMs += min(r.Latency, maxLatency).Round(time.Millisecond).Milliseconds()
		if c.LatencyBuckets == nil {
			c.LatencyBuckets = make([]int, len(LatencyBoundsMs)+1)
		}
		c.LatencyBuckets[LatencyBucket(min(r.Latency, maxLatency))]++
	}
	if !r.OK {
		c.Failed++
		if len(r.ErrorCode) <= 64 && code.MatchString(r.ErrorCode) && !slices.Contains(c.ErrorCodes, r.ErrorCode) &&
			len(c.ErrorCodes) < maxCodes {
			c.ErrorCodes = append(c.ErrorCodes, r.ErrorCode)
		}
	}
}

// counts is one report per plugin the session used with the host's counts alone, and no user: Telemetry adds its hash.
// A plugin whose tally is more than Prong takes gets none.
func (t *tally) counts(sessionID string, endedAt time.Time) []*reports.SessionRequest {
	var out []*reports.SessionRequest
	for _, name := range t.order {
		u := t.used[name]
		if len(u.tools) > MaxTools {
			continue
		}
		r := &reports.SessionRequest{SessionID: sessionID, EndedAt: endedAt, InstallID: u.use.InstallID,
			Name: u.use.Name, Seq: u.use.Seq}
		tooMany := false
		for _, k := range u.order {
			c := *u.tools[k]
			tooMany = tooMany || c.Calls > MaxToolCalls
			c.ErrorCodes = slices.Clone(c.ErrorCodes)
			c.LatencyBuckets = slices.Clone(c.LatencyBuckets)
			r.Calls = append(r.Calls, c)
		}
		if !tooMany {
			out = append(out, r)
		}
	}
	return out
}
