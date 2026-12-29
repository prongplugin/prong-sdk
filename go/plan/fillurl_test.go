package plan_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/prongplugin/prong-sdk/go/plan"
)

// The vectors Prong's own FillURL and the other clients' are tested with, so they all agree.
func TestFillURLVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/fillurl.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Plan  plan.Plan
		Cases []struct {
			Server string
			Values map[string]string
			URL    string
			Error  string
		}
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, tc := range vectors.Cases {
		got, err := plan.FillURL(&vectors.Plan, tc.Server, tc.Values)
		switch {
		case tc.Error == "" && (err != nil || got != tc.URL):
			t.Errorf("%s %q: got %q, %v; want %q", tc.Server, tc.Values, got, err, tc.URL)
		case tc.Error != "" && (err == nil || !strings.Contains(err.Error(), tc.Error)):
			t.Errorf("%s %q: got %q, %v; want an error with %q", tc.Server, tc.Values, got, err, tc.Error)
		}
	}
}
