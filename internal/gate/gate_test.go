package gate

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/enabled404/pq-half/internal/probe"
)

func TestParseMinGrade(t *testing.T) {
	for _, g := range []probe.Grade{
		probe.GradeFullPQ, probe.GradeHybridKEXOnly, probe.GradeClassicalFallback,
		probe.GradeSilentDowngrade, probe.GradeClassicalOnly,
	} {
		if got, err := ParseMinGrade(string(g)); err != nil || got != g {
			t.Errorf("ParseMinGrade(%q) = (%q, %v), want (%q, nil)", g, got, err, g)
		}
	}
	for _, bad := range []string{"", "UNKNOWN", "unknown", "PQ", "FULL", "HYBRID", "full-pq", " FULL-PQ"} {
		if got, err := ParseMinGrade(bad); err == nil {
			t.Errorf("ParseMinGrade(%q) = (%q, nil), want an error", bad, got)
		}
	}
}

func TestMeetsMinimum(t *testing.T) {
	cases := []struct {
		grade, min probe.Grade
		want       bool
	}{
		{probe.GradeFullPQ, probe.GradeFullPQ, true},
		{probe.GradeFullPQ, probe.GradeClassicalOnly, true},
		{probe.GradeHybridKEXOnly, probe.GradeHybridKEXOnly, true},
		{probe.GradeHybridKEXOnly, probe.GradeFullPQ, false},
		{probe.GradeClassicalFallback, probe.GradeHybridKEXOnly, false},
		{probe.GradeClassicalFallback, probe.GradeSilentDowngrade, true},
		{probe.GradeSilentDowngrade, probe.GradeClassicalFallback, false},
		{probe.GradeClassicalOnly, probe.GradeClassicalOnly, true},
		{probe.GradeClassicalOnly, probe.GradeSilentDowngrade, false},
		{probe.GradeUnknown, probe.GradeClassicalOnly, false},
		{probe.GradeUnknown, probe.GradeUnknown, false},
		{"", probe.GradeClassicalOnly, false},
	}
	for _, c := range cases {
		if got := MeetsMinimum(c.grade, c.min); got != c.want {
			t.Errorf("MeetsMinimum(%s, %s) = %v, want %v", c.grade, c.min, got, c.want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	pass, reason := Evaluate(probe.GradeHybridKEXOnly, probe.GradeHybridKEXOnly)
	if !pass || reason != "grades HYBRID-KEX-ONLY, meets minimum HYBRID-KEX-ONLY" {
		t.Errorf("Evaluate(HYBRID-KEX-ONLY, HYBRID-KEX-ONLY) = (%v, %q)", pass, reason)
	}
	pass, reason = Evaluate(probe.GradeClassicalOnly, probe.GradeHybridKEXOnly)
	if pass || reason != "grades CLASSICAL-ONLY, below minimum HYBRID-KEX-ONLY" {
		t.Errorf("Evaluate(CLASSICAL-ONLY, HYBRID-KEX-ONLY) = (%v, %q)", pass, reason)
	}
	pass, reason = Evaluate(probe.GradeUnknown, probe.GradeHybridKEXOnly)
	if pass || !strings.Contains(reason, "UNKNOWN") {
		t.Errorf("Evaluate(UNKNOWN, HYBRID-KEX-ONLY) = (%v, %q)", pass, reason)
	}
}

func TestResultJSON(t *testing.T) {
	pass, reason := Evaluate(probe.GradeHybridKEXOnly, probe.GradeHybridKEXOnly)
	r := Result{Host: "example.com", Grade: string(probe.GradeHybridKEXOnly),
		MinGrade: string(probe.GradeHybridKEXOnly), Pass: pass, Reason: reason}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var back Result
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if back != r {
		t.Errorf("JSON round-trip = %+v, want %+v", back, r)
	}
}
