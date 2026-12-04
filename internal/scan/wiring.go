package scan

import (
	"github.com/enabled404/pq-half/internal/grade"
	"github.com/enabled404/pq-half/internal/tlsprobe"
)

// Wiring for the teammate-owned packages.
//
// Assumption (DESIGN.md section 2 + internal/probe as the shared
// types): tlsprobe.ProbeTLS returns probe.TLSOutcome, grade.GradeTLS
// takes probe.TLSOutcome, and grade.GradeSSH takes
// sshprobe.SSHOutcome (an alias for probe.SSHOutcome, defined in
// internal/sshprobe). If a teammate defines a distinct TLSOutcome type
// in their own package instead of the shared probe type, this file is
// the one place that needs a conversion.
func init() {
	probeTLSFunc = tlsprobe.ProbeTLS
	gradeTLSFunc = grade.GradeTLS
	gradeSSHFunc = grade.GradeSSH
}
