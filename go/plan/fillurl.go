package plan //nolint:revive // package-comments: the package comment is in the generated plan.go, which revive skips

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// inputRef is how a server's URL names an input.
var inputRef = regexp.MustCompile(`\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}`)

// FillURL is a plan's server URL filled in with the values given for its inputs, by key (a missing one takes its
// input's default), and checked as an installer must check it before its host connects: each value is one of its
// input's choices and matches its pattern, and the filled URL is https, with its host on the server's domains where
// the host is an input. Errors name inputs, never values, which may be secret.
func FillURL(pl *Plan, server string, values map[string]string) (string, error) {
	srv, ok := pl.Servers[server]
	if !ok {
		return "", fmt.Errorf("the plan has no server %s", server)
	}
	var errs []error
	filled := inputRef.ReplaceAllStringFunc(srv.Remote.URL, func(ref string) string {
		k := inputRef.FindStringSubmatch(ref)[1]
		in, ok := pl.Inputs[k]
		if !ok {
			errs = append(errs, fmt.Errorf("input %s isn't in the plan", k))
			return ""
		}
		v, given := values[k]
		if !given && len(in.Default) > 0 {
			// A number's or a boolean's default goes in as its JSON (42, false); a string's without its quotes.
			if err := json.Unmarshal(in.Default, &v); err != nil {
				v = string(in.Default)
			}
		}
		switch {
		case v == "":
			errs = append(errs, fmt.Errorf("input %s has no value", k))
		case len(in.Choices) > 0 && !slices.Contains(in.Choices, v):
			errs = append(errs, fmt.Errorf("input %s isn't one of its choices", k))
		case in.Pattern != "":
			if match, err := patternMatcher(in.Pattern); err != nil || !match(v) {
				errs = append(errs, fmt.Errorf("input %s doesn't match its pattern", k))
			}
		}
		return v
	})
	if len(errs) > 0 {
		return "", errors.Join(errs...)
	}
	u, err := url.Parse(filled)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("server %s's filled URL isn't an https URL", server)
	}
	if hostHasInput(srv.Remote.URL) && !onDomains(u.Hostname(), srv.Remote.Domains) {
		return "", fmt.Errorf("server %s's filled URL is on none of %s", server, strings.Join(srv.Remote.Domains, ", "))
	}
	return filled, nil
}

// patternMatcher matches a whole value against an input's pattern, which is RE2 as Prong prints it.
func patternMatcher(pattern string) (func(string) bool, error) {
	// Parsed alone and anchored as a tree, not by wrapping its text: wrapped, "a)|(b" would close the wrapper and
	// leave b unanchored, and \Q would quote the wrapper's end.
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	whole := &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{{Op: syntax.OpBeginText}, parsed, {Op: syntax.OpEndText}}}
	re, err := regexp.Compile(whole.String())
	if err != nil {
		return nil, err
	}
	return re.MatchString, nil
}

// hostHasInput says a server URL's host refers to an input, or the URL starts with one, which then stands for its
// scheme and host at least.
func hostHasInput(raw string) bool {
	if loc := inputRef.FindStringIndex(raw); loc != nil && loc[0] == 0 {
		return true
	}
	// url.Parse takes the scheme in any case, so this must too, or HTTPS:// would carry an input past the domains.
	const scheme = "https://"
	if len(raw) < len(scheme) || !strings.EqualFold(raw[:len(scheme)], scheme) {
		return false
	}
	host := raw[len(scheme):]
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	return inputRef.MatchString(host)
}

// onDomains says host is one of domains or below one.
func onDomains(host string, domains []string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
