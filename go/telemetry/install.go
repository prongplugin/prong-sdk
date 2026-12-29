package telemetry

import (
	"errors"
	"fmt"
	"slices"

	"github.com/prongplugin/prong-sdk/go/plan"
	"github.com/prongplugin/prong-sdk/go/reports"
)

// ServerOutcome is how one server of a plan went: an outcome, with a reason for failedSignIn and unreachable.
type ServerOutcome struct {
	Outcome reports.OutcomeKind
	Reason  reports.Reason
}

// InstallRequest is reports.Install's request for a plan, with an outcome for each server by the plan's server keys.
// A server you have no outcome for yet is left out, to report when you know. A failedSignIn or unreachable without a
// reason says other.
func InstallRequest(p *plan.Plan, outcomes map[string]ServerOutcome) (*reports.InstallRequest, error) {
	r, err := installRequest(p)
	if err != nil {
		return nil, err
	}
	for key := range outcomes {
		if _, ok := p.Servers[key]; !ok {
			return nil, fmt.Errorf("telemetry: the plan has no server %q", key)
		}
	}
	for _, key := range serverKeys(p) {
		if o, ok := outcomes[key]; ok {
			r.Outcomes = append(r.Outcomes, outcome(o, key))
		}
	}
	return r, nil
}

// InstallRequestEvery is reports.Install's request for a plan with one outcome for every server, and for a plugin
// with no servers, for the whole plugin: an uninstall's removed (you revoked the tokens) or forgotten (you dropped them
// where the server can't revoke), say.
func InstallRequestEvery(p *plan.Plan, o ServerOutcome) (*reports.InstallRequest, error) {
	r, err := installRequest(p)
	if err != nil {
		return nil, err
	}
	keys := serverKeys(p)
	if len(keys) == 0 {
		r.Outcomes = append(r.Outcomes, outcome(o, ""))
	}
	for _, key := range keys {
		r.Outcomes = append(r.Outcomes, outcome(o, key))
	}
	return r, nil
}

func installRequest(p *plan.Plan) (*reports.InstallRequest, error) {
	if p == nil || p.InstallID == "" {
		return nil, errors.New("telemetry: report an install with the installId plugins.Get gave with its plan")
	}
	return &reports.InstallRequest{InstallID: p.InstallID, Name: p.Plugin, Seq: p.Seq, Outcomes: []reports.Outcome{}}, nil
}

func serverKeys(p *plan.Plan) []string {
	keys := make([]string, 0, len(p.Servers))
	for k := range p.Servers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func outcome(o ServerOutcome, server string) reports.Outcome {
	r := reports.Outcome{Server: server, Outcome: o.Outcome, Reason: o.Reason}
	if r.Reason == "" && (o.Outcome == reports.OutcomeFailedSignIn || o.Outcome == reports.OutcomeUnreachable) {
		r.Reason = reports.ReasonOther
	}
	return r
}

// ConnectOutcome is how connecting to one server went, for InstallRequest, from what connecting failed with (nil if
// nothing) and how many tools the server listed (negative if you didn't list them): installed with tools; unreachable
// with none (noTools), after a timeout or another failure; failedSignIn when the server wanted a sign-in that didn't
// come. A user who closed the sign-in is abandoned, which only you can tell.
func ConnectOutcome(err error, tools int) ServerOutcome {
	switch {
	case err == nil && tools == 0:
		return ServerOutcome{Outcome: reports.OutcomeUnreachable, Reason: reports.ReasonNoTools}
	case err == nil:
		return ServerOutcome{Outcome: reports.OutcomeInstalled}
	case signInNeeded(err):
		return ServerOutcome{Outcome: reports.OutcomeFailedSignIn, Reason: reports.ReasonOther}
	case timedOut(err):
		return ServerOutcome{Outcome: reports.OutcomeUnreachable, Reason: reports.ReasonTimeout}
	}
	return ServerOutcome{Outcome: reports.OutcomeUnreachable, Reason: reports.ReasonOther}
}
