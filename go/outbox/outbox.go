// Package outbox sends reports to Prong from a queue, off your request path, with retries.
package outbox

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	prong "github.com/prongplugin/prong-sdk/go"
	"github.com/prongplugin/prong-sdk/go/reports"
)

// Report is one report to send: exactly one of its fields is set.
type Report struct {
	Install  *reports.InstallRequest  `json:"install,omitempty"`
	Session  *reports.SessionRequest  `json:"session,omitempty"`
	Feedback *reports.FeedbackRequest `json:"feedback,omitempty"`
}

// Kind is which report it is: install, session or feedback.
func (r Report) Kind() string {
	switch {
	case r.Install != nil:
		return "install"
	case r.Session != nil:
		return "session"
	case r.Feedback != nil:
		return "feedback"
	}
	return ""
}

// Entry is a queued report as its store holds it.
type Entry struct {
	// ID is the store's own, for Remove and Later.
	ID     string
	Report Report
	// Attempts is how many times sending it has failed.
	Attempts int
}

// Store holds the reports an Outbox sends. MemoryStore is the default; keep them in your database instead so reports
// outlive a restart and several instances of your backend share one queue. A session report may carry a review and
// narrative in the model's words, so a store that writes to disk should seal it.
type Store interface {
	// Add queues a report, due at once.
	Add(ctx context.Context, r Report) error
	// Due is up to limit reports whose time has come, longest waiting first.
	Due(ctx context.Context, limit int) ([]Entry, error)
	// Remove drops a report, sent or refused.
	Remove(ctx context.Context, e Entry) error
	// Later counts a failed attempt and puts the report off for delay.
	Later(ctx context.Context, e Entry, delay time.Duration) error
	// WaitingInstall says an install report for installID is still queued.
	WaitingInstall(ctx context.Context, installID string) (bool, error)
}

// Event is something an Outbox reports to its log: what happened, never a report's contents or Prong's message.
type Event struct {
	// Name is session_texts_dropped when Prong didn't keep some of a session report's texts (a sign the prompt that
	// wrote them let a specific through), session_friction_dropped when it didn't keep some of its friction evidence or
	// their messages, or install_report_refused, session_report_refused or feedback_report_refused when Prong refused
	// a report, which sending again wouldn't change, so it was dropped.
	Name string
	// Texts are the texts dropped.
	Texts []reports.DroppedText
	// Friction is the friction evidence dropped, or only its messages, each with why.
	Friction []reports.DroppedFriction
	// Reason is why Prong refused the report.
	Reason prong.Reason
}

// Options are an Outbox's settings, each with a default.
type Options struct {
	// Store holds the queue: a MemoryStore unless given.
	Store Store
	// Batch is the most reports one Flush sends: 16.
	Batch int
	// Timeout is how long one report may take to send: 5 seconds.
	Timeout time.Duration
	// Log hears what happened to reports Prong took only in part, or refused.
	Log func(Event)
}

// Outbox sends reports to Prong from a queue, so your request path never waits on Prong. A report that fails is tried
// again later, backing off from 5 seconds to an hour, or after Prong's Retry-After when rate limited. Sending a report
// twice changes nothing at Prong (an install's outcomes and a session's report are each taken once), so a retry after
// a send that timed out is safe. A report Prong refuses is dropped, but for a session report whose install's own
// report is still queued: Prong takes a session report only once the install is reported. It's safe for concurrent
// use.
type Outbox struct {
	client  *prong.Client
	store   Store
	batch   int
	timeout time.Duration
	log     func(Event)

	mu      sync.Mutex
	running *flush
}

type flush struct {
	done chan struct{}
	sent int
	err  error
}

// New is an outbox sending with client. opts may be nil.
func New(client *prong.Client, opts *Options) *Outbox {
	if opts == nil {
		opts = &Options{}
	}
	o := &Outbox{client: client, store: opts.Store, batch: opts.Batch, timeout: opts.Timeout, log: opts.Log}
	if o.store == nil {
		o.store = NewMemoryStore(0)
	}
	if o.batch <= 0 {
		o.batch = 16
	}
	if o.timeout <= 0 {
		o.timeout = 5 * time.Second
	}
	if o.log == nil {
		o.log = func(Event) {}
	}
	return o
}

// Store is the store the outbox sends from.
func (o *Outbox) Store() Store { return o.store }

// Add queues a report, to go with the next Flush.
func (o *Outbox) Add(ctx context.Context, r Report) error {
	if r.Kind() == "" {
		return errors.New("outbox: a report needs one request")
	}
	return o.store.Add(ctx, r)
}

// Flush sends the reports that are due, one batch, and says how many Prong took. A call made while another runs waits
// for it and shares its result. It fails only when the store does.
func (o *Outbox) Flush(ctx context.Context) (int, error) {
	o.mu.Lock()
	f := o.running
	if f == nil {
		f = &flush{done: make(chan struct{})}
		o.running = f
		go func() {
			// The flush outlives a caller that stops waiting for it, so others sharing it get its result.
			f.sent, f.err = o.send(context.WithoutCancel(ctx))
			o.mu.Lock()
			o.running = nil
			o.mu.Unlock()
			close(f.done)
		}()
	}
	o.mu.Unlock()
	select {
	case <-f.done:
		return f.sent, f.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (o *Outbox) send(ctx context.Context) (int, error) {
	due, err := o.store.Due(ctx, o.batch)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, e := range due {
		err := o.sendOne(ctx, e.Report)
		if err == nil {
			if err := o.store.Remove(ctx, e); err != nil {
				return sent, err
			}
			sent++
			continue
		}
		var pe *prong.Error
		if errors.As(err, &pe) && pe.Reason == prong.ReasonInvalidArgument {
			waiting := false
			if e.Report.Session != nil {
				if waiting, err = o.store.WaitingInstall(ctx, e.Report.Session.InstallID); err != nil {
					return sent, err
				}
			}
			if !waiting {
				o.log(Event{Name: e.Report.Kind() + "_report_refused", Reason: pe.Reason})
				if err := o.store.Remove(ctx, e); err != nil {
					return sent, err
				}
				continue
			}
		}
		delay := min(time.Hour, time.Duration(5<<min(10, e.Attempts))*time.Second)
		if errors.As(err, &pe) && pe.Reason == prong.ReasonRateLimited {
			delay = time.Minute
			if pe.RetryAfter > 0 {
				delay = max(time.Second, pe.RetryAfter)
			}
		}
		if err := o.store.Later(ctx, e, delay); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

func (o *Outbox) sendOne(ctx context.Context, r Report) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	switch {
	case r.Install != nil:
		_, err := reports.Install(ctx, o.client, r.Install)
		return err
	case r.Feedback != nil:
		_, err := reports.Feedback(ctx, o.client, r.Feedback)
		return err
	case r.Session != nil:
		res, err := reports.Session(ctx, o.client, r.Session)
		if err == nil && len(res.TextsDropped) > 0 {
			o.log(Event{Name: "session_texts_dropped", Texts: res.TextsDropped})
		}
		if err == nil && len(res.FrictionDropped) > 0 {
			o.log(Event{Name: "session_friction_dropped", Friction: res.FrictionDropped})
		}
		return err
	}
	return nil
}

// MemoryStore is a Store in this process's memory: what's queued is lost when the process ends.
type MemoryStore struct {
	mu      sync.Mutex
	entries []*memoryEntry
	next    int
	max     int
}

type memoryEntry struct {
	Entry
	dueAt time.Time
}

// NewMemoryStore is a store holding at most limit reports (10,000 if limit is 0): past it, the longest waiting is dropped.
func NewMemoryStore(limit int) *MemoryStore {
	if limit <= 0 {
		limit = 10_000
	}
	return &MemoryStore{max: limit}
}

// Len is how many reports are queued.
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Add queues a report, due at once.
func (s *MemoryStore) Add(_ context.Context, r Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	s.entries = append(s.entries, &memoryEntry{Entry: Entry{ID: strconv.Itoa(s.next), Report: r}, dueAt: time.Now()})
	if len(s.entries) > s.max {
		s.entries = s.entries[1:]
	}
	return nil
}

// Due is up to limit reports whose time has come, longest waiting first.
func (s *MemoryStore) Due(_ context.Context, limit int) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var due []*memoryEntry
	for _, e := range s.entries {
		if !e.dueAt.After(now) {
			due = append(due, e)
		}
	}
	slices.SortStableFunc(due, func(a, b *memoryEntry) int { return a.dueAt.Compare(b.dueAt) })
	var out []Entry
	for _, e := range due[:min(limit, len(due))] {
		out = append(out, e.Entry)
	}
	return out, nil
}

// Remove drops a report.
func (s *MemoryStore) Remove(_ context.Context, e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range s.entries {
		if m.ID == e.ID {
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			break
		}
	}
	return nil
}

// Later counts a failed attempt and puts the report off for delay.
func (s *MemoryStore) Later(_ context.Context, e Entry, delay time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.entries {
		if m.ID == e.ID {
			m.Attempts++
			m.dueAt = time.Now().Add(delay)
		}
	}
	return nil
}

// WaitingInstall says an install report for installID is still queued.
func (s *MemoryStore) WaitingInstall(_ context.Context, installID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.entries {
		if m.Report.Install != nil && m.Report.Install.InstallID == installID {
			return true, nil
		}
	}
	return false, nil
}
