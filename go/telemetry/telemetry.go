// Package telemetry reports how Prong's plugins do in your agent without asking its model: each call to a plugin's
// tools, counted as the host makes it, in sessions that end on their own; and how installs went; all sent through an
// outbox. It keeps no arguments, results or messages: per tool, only how many calls, how many failed and with what
// codes, how big the results were and how long the calls took, and friction evidence (FrictionLog), which holds no
// values either.
//
//	t := telemetry.New(telemetry.Options{Client: client})
//	defer t.Close(context.Background())
//	use := telemetry.ServerUse{PluginUse: telemetry.PluginUse{Name: p.Plugin, Seq: p.Seq, InstallID: p.InstallID}, Server: "acme"}
//	tools := t.Instrument(session, use, conversationID) // session is an *mcp.ClientSession
//	res, err := tools.CallTool(ctx, &mcp.CallToolParams{Name: "search_contacts", Arguments: args})
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	prong "github.com/prongplugin/prong-sdk/go"
	"github.com/prongplugin/prong-sdk/go/oauth"
	"github.com/prongplugin/prong-sdk/go/outbox"
	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/reports"
)

// SessionIdle is how long a session may go without activity before it ends, unless Options say otherwise.
const SessionIdle = 30 * time.Minute

const maxUnqueued = 10_000

// ServerUse is one server of a plugin installed through Prong: the plan's plugin, release and installId, and the
// server's key in the plan.
type ServerUse struct {
	PluginUse
	Server string
}

// ToolCaller is the part of an MCP client session that Instrument watches. The go-sdk's *mcp.ClientSession is one.
type ToolCaller interface {
	CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error)
}

// ObservedCall is one call as Instrument saw it, handed to Options.Observe in your own process. It holds what the host
// sent and what came back, which never go to Prong: look at them there, or derive what you may send (an argument's
// shape, an error's code) from them.
type ObservedCall struct {
	Session *Session
	Server  ServerUse
	Tool    string
	// Params is what the host passed to CallTool, arguments and all.
	Params *mcp.CallToolParams
	// Result is what came back, or Err what the call failed with.
	Result *mcp.CallToolResult
	Err    error
	// Counted is the call as the session's tally took it; nil for a failure that was the host's, not counted.
	Counted *CallResult
}

// Options are Telemetry's settings. Only Client is required.
type Options struct {
	// Client sends the reports. Session reports need your backend's secret key (or a sandbox key while you build).
	Client *prong.Client
	// Idle is how long a session may go without activity before it ends: SessionIdle unless given.
	Idle time.Duration
	// Interval is how often Telemetry ends idle sessions and sends what's queued: every 5 seconds unless given.
	// Negative turns the timer off, for a host that calls Tick on its own schedule.
	Interval time.Duration
	// Outbox are the outbox's settings: where reports wait, and how they're sent.
	Outbox *outbox.Options
	// Observe hears each call Instrument saw, with what was sent and what came back, in your process. Nothing it sees
	// is sent to Prong. A panic in it is recovered and ignored.
	Observe func(ObservedCall)
	// Review is the optional judgement by your own model. Leave it out and each report carries the host's counts
	// alone, which Prong adds to the plugin's totals with no stars. Given, it's called once a session ends, from the
	// goroutine ending it (Tick, Close or Session.End): give your model the session with the session's Prompt as one
	// more message, and return its answer, read with ParseJudgements. A plugin it leaves out or judges outside the
	// rubric, and every plugin when it fails, panics or returns nil, is reported with its counts alone. Telemetry never
	// calls a model itself.
	Review func(context.Context, EndedSession) (*Judgements, error)
	// Check has a model look at the texts Review wrote before anything is sent. Give it the prompt alone, never the
	// session: it's there to drop a text that says something of the session, and a fresh reader can tell. Return its
	// answer, read with ParseTextVerdicts. Only the texts it says to keep are sent; when it fails, panics or returns
	// nil, none are, and the stars and counts still go. It isn't called for a review with no texts. We recommend it
	// wherever you use Review.
	Check func(ctx context.Context, prompt string) (*TextVerdicts, error)
	// Friction is whether each session's reports carry friction evidence (see FrictionLog): the shapes of the calls
	// to a tool that failed and then worked, or that its schema rejects, with their codes and cleaned messages, never
	// a value.
	Friction FrictionOptions
	// UserSalt is the secret PluginUse's User and ReportInstallFor's user are hashed under (see UserHash), at least 16
	// characters; needed only to send users. Make it once with NewUserSalt, keep it as you keep a secret, and never
	// change it: a new salt makes every user new, which restarts their retention.
	UserSalt string
}

// FrictionOptions say what friction evidence Telemetry sends: all of it unless told otherwise.
type FrictionOptions struct {
	// Off sends none.
	Off bool
	// NoMessages leaves failures' messages out.
	NoMessages bool
}

type state struct {
	session    *Session
	tally      tally
	friction   *FrictionLog
	lastActive time.Time
	inFlight   int
	ended      bool
}

// Telemetry counts the calls of the MCP clients it instruments, sends a session's counts once the session ends, and
// reports the installs you give it. It's safe for concurrent use.
type Telemetry struct {
	outbox   *outbox.Outbox
	idle     time.Duration
	observe  func(ObservedCall)
	review   func(context.Context, EndedSession) (*Judgements, error)
	check    func(context.Context, string) (*TextVerdicts, error)
	friction FrictionOptions
	userSalt string
	stop     chan struct{}
	stopped  sync.Once
	done     chan struct{}

	mu sync.Mutex
	// queueing is how many Ticks and Session.Ends are under way, whose reports are in no list Close would find, and
	// queued says it changed.
	queueing int
	queued   *sync.Cond
	sessions map[string]*state
	// schemas are the input schemas of each server's tools, by installId and server, then tool.
	schemas map[[2]string]map[string]any
	// ended are sessions that ended while a call held the lock, waiting to be queued by the next Tick.
	ended []*state
	// unqueued are reports the store wouldn't take (a database briefly down, say), offered again on each Tick, since
	// their session has ended and nothing else would make them again.
	unqueued []outbox.Report
}

// New is a Telemetry sending through its own outbox, ticking every Interval until Close. It panics for a UserSalt
// shorter than 16 characters.
func New(opts Options) *Telemetry {
	if opts.UserSalt != "" && utf8.RuneCountInString(opts.UserSalt) < minUserSalt {
		panic("telemetry: Options.UserSalt needs at least 16 characters; make one with NewUserSalt")
	}
	t := &Telemetry{outbox: outbox.New(opts.Client, opts.Outbox), idle: opts.Idle, observe: opts.Observe,
		review: opts.Review, check: opts.Check, friction: opts.Friction, userSalt: opts.UserSalt, sessions: map[string]*state{},
		schemas: map[[2]string]map[string]any{}, stop: make(chan struct{}), done: make(chan struct{})}
	t.queued = sync.NewCond(&t.mu)
	if t.idle <= 0 {
		t.idle = SessionIdle
	}
	interval := opts.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	if interval < 0 {
		close(t.done)
		return t
	}
	go func() {
		defer close(t.done)
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
				_ = t.Tick(context.Background())
			}
		}
	}()
	return t
}

// Outbox is the outbox reports go through, for feedback reports of your own.
func (t *Telemetry) Outbox() *outbox.Outbox { return t.outbox }

// Session is the session under key (a conversation's id, say), marked active now. One idle for Idle ends first, and
// a new one, with a new id, starts in its place.
func (t *Telemetry) Session(key string) *Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current(key).session
}

// current is the live session under key, marked active. The caller holds t.mu.
func (t *Telemetry) current(key string) *state {
	now := time.Now()
	s := t.sessions[key]
	if s != nil && s.inFlight == 0 && now.Sub(s.lastActive) >= t.idle {
		t.endLocked(s)
		t.ended = append(t.ended, s)
		s = nil
	}
	if s == nil {
		s = &state{lastActive: now}
		if !t.friction.Off {
			s.friction = NewFrictionLog(t.friction.NoMessages)
		}
		s.session = &Session{t: t, state: s, Key: key, ID: newID()}
		t.sessions[key] = s
	}
	s.lastActive = now
	return s
}

// endLocked marks a session ended and says whether it wasn't already. The caller holds t.mu.
func (t *Telemetry) endLocked(s *state) bool {
	if s.ended {
		return false
	}
	s.ended = true
	if t.sessions[s.session.Key] == s {
		delete(t.sessions, s.session.Key)
	}
	return true
}

// Instrument wraps an MCP client session for one server of a plugin installed through Prong: its CallTool calls are
// counted in the session under key, whichever is current when each is made. A call counts as failed when it returns
// isError or fails: a JSON-RPC error with its code, a deadline as "timeout", and a connection that broke with no code.
// A call that failed because of the host isn't the plugin's and isn't counted: one whose context the host canceled, or
// one the server wanted a sign-in for (HTTP 401 or 403, or a sign-in the oauth package started or couldn't make). The
// tools its ListTools answers with give friction evidence their input schemas: list them through it, or give them to
// Tools. It panics for a server whose User is set without Options.UserSalt.
func (t *Telemetry) Instrument(c ToolCaller, server ServerUse, key string) *Instrumented {
	t.checkUser(server.PluginUse)
	return &Instrumented{t: t, c: c, server: server, key: key}
}

// Tools gives friction evidence the input schemas of a server's tools, as its tools/list answered: which keys an
// argument's shape may name, and what a call's arguments are checked against. Each tool's latest schema counts.
// Instrument's client does it for you when you list tools through it.
func (t *Telemetry) Tools(server ServerUse, tools []*mcp.Tool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := [2]string{server.InstallID, server.Server}
	m := t.schemas[k]
	if m == nil {
		m = map[string]any{}
		t.schemas[k] = m
	}
	for _, tool := range tools {
		if tool != nil && tool.InputSchema != nil {
			m[tool.Name] = tool.InputSchema
		}
	}
}

// Instrumented is an MCP client session whose calls Telemetry counts.
type Instrumented struct {
	t      *Telemetry
	c      ToolCaller
	server ServerUse
	key    string
}

// ToolLister is the part of an MCP client session Instrumented.ListTools calls. The go-sdk's *mcp.ClientSession is
// one.
type ToolLister interface {
	ListTools(ctx context.Context, params *mcp.ListToolsParams) (*mcp.ListToolsResult, error)
}

// ListTools lists the server's tools through the session Instrument wrapped, which must be a ToolLister, and keeps
// their input schemas for friction evidence.
func (i *Instrumented) ListTools(ctx context.Context, params *mcp.ListToolsParams) (*mcp.ListToolsResult, error) {
	l, ok := i.c.(ToolLister)
	if !ok {
		return nil, errors.New("telemetry: the instrumented session has no ListTools")
	}
	res, err := l.ListTools(ctx, params)
	if err == nil && res != nil {
		i.t.Tools(i.server, res.Tools)
	}
	return res, err
}

// CallTool calls a tool through the session Instrument wrapped, and counts the call.
func (i *Instrumented) CallTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	t := i.t
	t.mu.Lock()
	s := t.current(i.key)
	s.inFlight++
	t.mu.Unlock()
	tool := ""
	var args any
	if params != nil {
		tool, args = params.Name, params.Arguments
	}
	started := time.Now()
	res, err := i.c.CallTool(ctx, params)
	var counted *CallResult
	if err != nil {
		counted = thrown(ctx, err)
	} else {
		counted = returned(res)
	}
	var evidence *reports.Attempt
	if counted != nil && s.friction != nil {
		evidence = i.attempt(s.friction, tool, args, *counted, res, err)
	}
	t.mu.Lock()
	now := time.Now()
	s.inFlight--
	if counted != nil {
		counted.Latency = now.Sub(started)
	}
	// An ended session is being queued without the lock, from what it held when it ended.
	if !s.ended {
		s.lastActive = now
		if counted != nil {
			s.tally.call(i.server.PluginUse, i.server.Server, tool, *counted)
		}
		if evidence != nil {
			s.friction.mu.Lock()
			s.friction.record(i.server.PluginUse, i.server.Server, tool, counted.OK, *evidence)
			s.friction.mu.Unlock()
		}
	}
	t.mu.Unlock()
	if t.observe != nil {
		func() {
			// An observer's mistake mustn't change what the host's call returns.
			defer func() { _ = recover() }()
			t.observe(ObservedCall{Session: s.session, Server: i.server, Tool: tool, Params: params, Result: res, Err: err,
				Counted: counted})
		}()
	}
	return res, err
}

// attempt is the call as friction evidence, or nil when its arguments or the tool's schema can't be read: that
// mustn't change what the host's call returns.
func (i *Instrumented) attempt(l *FrictionLog, tool string, args any, c CallResult, res *mcp.CallToolResult,
	err error) (a *reports.Attempt) {
	defer func() {
		if recover() != nil {
			a = nil
		}
	}()
	i.t.mu.Lock()
	schema := i.t.schemas[[2]string{i.server.InstallID, i.server.Server}][tool]
	i.t.mu.Unlock()
	call := FrictionCall{Server: i.server.Server, Tool: tool, Args: args, InputSchema: schema, OK: c.OK,
		ErrorCode: c.ErrorCode}
	if !c.OK {
		call.Message = FailureMessage(res, err)
	}
	attempt := l.attempt(call)
	return &attempt
}

// ReportInstall queues how an install went, by the plan's server keys, as InstallRequest makes it, for no user in
// particular: ReportInstallFor names one.
func (t *Telemetry) ReportInstall(ctx context.Context, p *plan.Plan, outcomes map[string]ServerOutcome) error {
	return t.ReportInstallFor(ctx, p, "", outcomes)
}

// ReportInstallFor is ReportInstall for the user the plugin was installed for, by your agent's own id for them, as
// PluginUse's User: the report carries only its hash under Options.UserSalt, which it fails without.
func (t *Telemetry) ReportInstallFor(ctx context.Context, p *plan.Plan, user string,
	outcomes map[string]ServerOutcome) error {
	r, err := InstallRequest(p, outcomes)
	if err != nil {
		return err
	}
	return t.addInstall(ctx, r, user)
}

// ReportInstallEvery queues one outcome for every server of a plan, as InstallRequestEvery makes it, for no user in
// particular: ReportInstallEveryFor names one.
func (t *Telemetry) ReportInstallEvery(ctx context.Context, p *plan.Plan, o ServerOutcome) error {
	return t.ReportInstallEveryFor(ctx, p, "", o)
}

// ReportInstallEveryFor is ReportInstallEvery for the user the plugin was installed for, as ReportInstallFor.
func (t *Telemetry) ReportInstallEveryFor(ctx context.Context, p *plan.Plan, user string, o ServerOutcome) error {
	r, err := InstallRequestEvery(p, o)
	if err != nil {
		return err
	}
	return t.addInstall(ctx, r, user)
}

func (t *Telemetry) addInstall(ctx context.Context, r *reports.InstallRequest, user string) error {
	if user != "" && t.userSalt == "" {
		return errors.New("telemetry: reporting an install's user needs Options.UserSalt")
	}
	r.User = t.userHash(user)
	return t.outbox.Add(ctx, outbox.Report{Install: r})
}

// Tick ends the sessions that have been idle for Idle, offers the store again any report it refused, and sends what's
// queued. The timer calls it.
func (t *Telemetry) Tick(ctx context.Context) error {
	now := time.Now()
	t.mu.Lock()
	t.queueing++
	defer t.doneQueueing()
	ended := t.ended
	t.ended = nil
	for _, s := range t.sessions {
		if s.inFlight == 0 && now.Sub(s.lastActive) >= t.idle && t.endLocked(s) {
			ended = append(ended, s)
		}
	}
	t.mu.Unlock()
	return t.send(ctx, ended)
}

func (t *Telemetry) doneQueueing() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.queueing--
	t.queued.Broadcast()
}

// Close ends every session, stops the timer, waits, as long as ctx lasts, for a Tick or Session.End that's running and
// sends what's queued once. What Prong doesn't take stays queued.
func (t *Telemetry) Close(ctx context.Context) error {
	t.stopped.Do(func() { close(t.stop) })
	<-t.done
	stop := context.AfterFunc(ctx, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.queued.Broadcast()
	})
	defer stop()
	t.mu.Lock()
	for t.queueing > 0 && ctx.Err() == nil {
		t.queued.Wait()
	}
	ended := t.ended
	t.ended = nil
	for _, s := range t.sessions {
		if t.endLocked(s) {
			ended = append(ended, s)
		}
	}
	t.mu.Unlock()
	return t.send(ctx, ended)
}

func (t *Telemetry) send(ctx context.Context, ended []*state) error {
	for _, s := range ended {
		t.queue(ctx, s)
	}
	t.mu.Lock()
	retry := t.unqueued
	t.unqueued = nil
	t.mu.Unlock()
	for _, r := range retry {
		t.enqueue(ctx, r)
	}
	_, err := t.outbox.Flush(ctx)
	return err
}

// queue queues an ended session's reports. Its tally and friction no longer change: every change checks ended under
// t.mu.
func (t *Telemetry) queue(ctx context.Context, s *state) {
	plugins := s.tally.plugins()
	if len(plugins) == 0 {
		return
	}
	evidence := map[string][]reports.Friction{}
	n := 0
	if s.friction != nil {
		for _, p := range plugins {
			evidence[p.Name] = s.friction.Friction(p)
			n += len(evidence[p.Name])
		}
	}
	var judged []*reports.SessionRequest
	if t.review != nil {
		ended := EndedSession{Key: s.session.Key, ID: s.session.ID, EndedAt: s.lastActive, Plugins: plugins, Friction: n,
			prompt: s.tally.prompt()}
		if answer := t.checkTexts(ctx, &s.tally, t.ask(ctx, ended)); answer != nil {
			judged = s.tally.reports(s.session.ID, s.lastActive, answer)
		}
	}
	for _, r := range s.tally.counts(s.session.ID, s.lastActive) {
		if !slices.ContainsFunc(judged, func(j *reports.SessionRequest) bool { return j.Name == r.Name }) {
			judged = append(judged, r)
		}
	}
	users := map[string]string{}
	for _, p := range plugins {
		users[p.Name] = t.userHash(p.User)
	}
	for _, r := range judged {
		r.Friction = evidence[r.Name]
		r.User = users[r.Name]
		t.enqueue(ctx, outbox.Report{Session: r})
	}
}

// ask is the review's answer, or nil when it failed or panicked: the reports then carry the counts alone.
func (t *Telemetry) ask(ctx context.Context, s EndedSession) (answer *Judgements) {
	defer func() {
		if recover() != nil {
			answer = nil
		}
	}()
	answer, err := t.review(ctx, s)
	if err != nil {
		return nil
	}
	return answer
}

// checkTexts is the answer with only the texts Check said to keep, or the answer itself when there's no Check.
func (t *Telemetry) checkTexts(ctx context.Context, ty *tally, answer *Judgements) (kept *Judgements) {
	if t.check == nil || answer == nil {
		return answer
	}
	defer func() {
		if recover() != nil {
			kept = checked(answer, nil)
		}
	}()
	prompt, err := ty.checkPrompt(answer)
	if err != nil {
		return checked(answer, nil)
	}
	if prompt == "" {
		return answer
	}
	v, err := t.check(ctx, prompt)
	if err != nil {
		v = nil
	}
	return checked(answer, v)
}

func (t *Telemetry) enqueue(ctx context.Context, r outbox.Report) {
	if err := t.outbox.Add(ctx, r); err != nil {
		t.mu.Lock()
		t.unqueued = append(t.unqueued, r)
		if len(t.unqueued) > maxUnqueued {
			t.unqueued = t.unqueued[1:]
		}
		t.mu.Unlock()
	}
}

// Session is one session of your agent's: the calls to plugins it made from its start to its end, reported to Prong
// once it ends, one report per plugin it used. Get one with Telemetry.Session.
type Session struct {
	t     *Telemetry
	state *state
	// Key is the one it was made under; ID is its own, generated, which its reports carry as sessionId.
	Key, ID string
}

// Use records that the session used a plugin with or without a call: a skills-only plugin has none. Like Call, it
// marks the session active, and once the session has ended it goes to the next one under its key. It panics for a
// User set without Options.UserSalt.
func (s *Session) Use(p PluginUse) {
	s.t.checkUser(p)
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	s.t.current(s.Key).tally.entry(p)
}

// Call records a call the host made to a plugin's tool without Instrument, and marks the session active. Record only
// a call that reached the server: one the host stopped itself (sign-in needed, arguments it refused) isn't the
// plugin's. Once the session has ended, the call goes to the next session under its key, as Instrument's do. It
// panics for a User set without Options.UserSalt.
func (s *Session) Call(server ServerUse, tool string, r CallResult) {
	s.t.checkUser(server.PluginUse)
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	s.t.current(s.Key).tally.call(server.PluginUse, server.Server, tool, r)
}

// End ends the session now, rather than after Idle, and queues its reports: a report the outbox's store refuses is
// held and offered again on the next Tick. The next Telemetry.Session under its key starts a new one. A call still
// running when it ends isn't counted.
func (s *Session) End(ctx context.Context) {
	s.t.mu.Lock()
	s.t.queueing++
	defer s.t.doneQueueing()
	ended := s.t.endLocked(s.state)
	s.t.mu.Unlock()
	if ended {
		s.t.queue(ctx, s.state)
	}
}

func returned(res *mcp.CallToolResult) *CallResult {
	if res == nil {
		return &CallResult{OK: true}
	}
	r := &CallResult{OK: !res.IsError, ResultBytes: jsonBytes(res)}
	if !r.OK {
		r.ErrorCode = "isError"
	}
	return r
}

func thrown(ctx context.Context, err error) *CallResult {
	if errors.Is(ctx.Err(), context.Canceled) || signInNeeded(err) {
		return nil
	}
	if timedOut(err) {
		return &CallResult{ErrorCode: "timeout"}
	}
	if c, ok := rpcCode(err); ok {
		return &CallResult{ErrorCode: strconv.FormatInt(c, 10)}
	}
	return &CallResult{}
}

// signInNeeded says the call failed for want of a sign-in. The go-sdk's streamable transport says a 401 or 403 only in
// its error's text, which ends with the status's.
func signInNeeded(err error) bool {
	var refused *oauth.SignInError
	if errors.Is(err, oauth.ErrSignInStarted) || errors.As(err, &refused) {
		return true
	}
	msg := err.Error()
	return strings.HasSuffix(msg, ": Unauthorized") || strings.HasSuffix(msg, ": Forbidden")
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// rpcCode is the code of the server's JSON-RPC error, if the call failed with one. The go-sdk marks a request its
// transport refused with a JSON-RPC error of its own, which isn't the server's.
func rpcCode(err error) (int64, bool) {
	var e *jsonrpc.Error
	if !errors.As(err, &e) || e.Code == -32005 && e.Message == "rejected by transport" {
		return 0, false
	}
	return e.Code, true
}

// counter counts the bytes written to it.
type counter int64

func (c *counter) Write(p []byte) (int, error) {
	*c += counter(len(p))
	return len(p), nil
}

// jsonBytes is the size of v as UTF-8 JSON, counted as it's encoded rather than kept: a result can be megabytes.
func jsonBytes(v any) int64 {
	var n counter
	enc := json.NewEncoder(&n)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return 0
	}
	return int64(n) - 1 // Encode's newline
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
