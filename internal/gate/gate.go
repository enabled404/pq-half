// Package gate evaluates a scan grade against a minimum grade for CI
// use (DESIGN.md section 7, `pq-half gate`). The strictness order is
// FULL-PQ > HYBRID-KEX-ONLY > CLASSICAL-FALLBACK > SILENT-DOWNGRADE >
// CLASSICAL-ONLY. UNKNOWN never meets any minimum, and a scan that
// could not run at all is reported by the CLI as UNREACHABLE, which
// also never passes.
package gate

import (
	"fmt"

	"github.com/enabled404/pq-half/internal/probe"
)

// strictness orders the real grades best-first. A grade meets a minimum
// when its strictness is at least the minimum's.
var strictness = map[probe.Grade]int{
	probe.GradeFullPQ:            5,
	probe.GradeHybridKEXOnly:     4,
	probe.GradeClassicalFallback: 3,
	probe.GradeSilentDowngrade:   2,
	probe.GradeClassicalOnly:     1,
}

// ParseMinGrade parses a --min-grade value. Only the five real grades
// are valid minima: UNKNOWN is not a bar a host can meet, so it is
// rejected as a usage error.
func ParseMinGrade(s string) (probe.Grade, error) {
	g := probe.Grade(s)
	if _, ok := strictness[g]; !ok {
		return "", fmt.Errorf("gate: invalid --min-grade %q (want one of FULL-PQ, HYBRID-KEX-ONLY, CLASSICAL-FALLBACK, SILENT-DOWNGRADE, CLASSICAL-ONLY)", s)
	}
	return g, nil
}

// MeetsMinimum reports whether grade meets or beats min. UNKNOWN never
// meets any minimum.
func MeetsMinimum(grade, min probe.Grade) bool {
	g, ok := strictness[grade]
	if !ok {
		return false
	}
	return g >= strictness[min]
}

// Evaluate returns whether grade passes the minimum and a one-line
// reason fragment: "grades <grade>, meets minimum <min>" on a pass,
// "grades <grade>, below minimum <min>" on a fail, and a named
// UNKNOWN reason when the grade could not be determined.
func Evaluate(grade, min probe.Grade) (pass bool, reason string) {
	if grade == probe.GradeUnknown || grade == "" {
		return false, fmt.Sprintf("grade is UNKNOWN, cannot meet minimum %s", min)
	}
	if MeetsMinimum(grade, min) {
		return true, fmt.Sprintf("grades %s, meets minimum %s", grade, min)
	}
	return false, fmt.Sprintf("grades %s, below minimum %s", grade, min)
}

// Result is the machine-readable gate outcome (--json).
type Result struct {
	Host     string `json:"host"`
	Grade    string `json:"grade"` // a real grade, UNKNOWN, or UNREACHABLE
	MinGrade string `json:"min_grade"`
	Pass     bool   `json:"pass"`
	Reason   string `json:"reason"`
}
