// Package scan orchestrates a pq-half scan: it runs the TLS matrix
// (via tlsprobe) and, when requested, the SSH matrix (via sshprobe),
// grades both sides (via grade), computes the overall grade, signs the
// result and optionally writes the proof bundle (via bundle).
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/bundle"
	"github.com/enabled404/pq-half/internal/dial"
	"github.com/enabled404/pq-half/internal/probe"
	"github.com/enabled404/pq-half/internal/sshprobe"
)

// Version is the tool version stamped on every ScanResult.
const Version = "v1.1.0"

// Options controls one scan run.
type Options struct {
	Host           string
	Port           int
	SSH            bool
	SSHPort        int
	Timeout        time.Duration
	ProofBundleDir string // "" means no bundle written
	SigningKeyPath string // "" means default ~/.config/pq-half/signing.key
}

// The TLS prober and grading functions are package-level variables so
// tests can substitute stubs for the teammate-owned packages. In
// production they are wired to the real implementations by wiring.go's
// init; sshprobe is owned by this task and is called directly.
var (
	probeTLSFunc func(ctx context.Context, host string, port int, timeout time.Duration) (probe.TLSOutcome, error)
	gradeTLSFunc func(o probe.TLSOutcome) (probe.Grade, []probe.RoleVerdict)
	gradeSSHFunc func(o probe.SSHOutcome) (probe.Grade, []probe.RoleVerdict)
)

// severity orders grades worst-first for the overall grade. UNKNOWN
// (0) never wins over a real grade.
var severity = map[probe.Grade]int{
	probe.GradeUnknown:           0,
	probe.GradeFullPQ:            1,
	probe.GradeHybridKEXOnly:     2,
	probe.GradeClassicalFallback: 3,
	probe.GradeSilentDowngrade:   4,
	probe.GradeClassicalOnly:     5,
}

// Run runs the probe matrices and assembles the ScanResult. It returns
// a non-nil error (with a nil result) for invalid options, for a
// missing TLS/grade wiring, or when every requested probe matrix failed
// at the call level so no probe ran at all. A non-nil result is
// returned together with an error when the probes ran but signing or
// bundle writing failed; the result is still usable in that case.
func Run(ctx context.Context, opts Options) (*probe.ScanResult, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return nil, errors.New("scan: empty host")
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return nil, fmt.Errorf("scan: invalid port %d", opts.Port)
	}
	if opts.SSH && (opts.SSHPort < 1 || opts.SSHPort > 65535) {
		return nil, fmt.Errorf("scan: invalid ssh port %d", opts.SSHPort)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if probeTLSFunc == nil || gradeTLSFunc == nil || gradeSSHFunc == nil {
		return nil, errors.New("scan: TLS prober/grading not wired")
	}

	started := time.Now().UTC()
	r := &probe.ScanResult{
		Tool:        "pq-half",
		ToolVersion: Version,
		Target:      opts.Host,
		Host:        opts.Host,
		Port:        opts.Port,
		ProxyUsed:   dial.ProxyFor(opts.Host),
		StartedAt:   started.Format(time.RFC3339),
	}
	if opts.SSH {
		r.SSHPort = opts.SSHPort
	}

	// TLS matrix.
	var tlsOutcome probe.TLSOutcome
	var tlsErr error
	tlsOutcome, tlsErr = probeTLSFunc(ctx, opts.Host, opts.Port, timeout)
	tlsOK := len(tlsOutcome.Probes) > 0
	if tlsOK {
		r.TLSProbes = tlsOutcome.Probes
		r.TLSCertChain = tlsOutcome.CertChain
		r.TLSClientAuth = tlsOutcome.ClientAuth
	}

	// SSH matrix.
	var sshOutcome probe.SSHOutcome
	var sshErr error
	sshOK := false
	if opts.SSH {
		sshOutcome, sshErr = sshprobe.ProbeSSH(ctx, opts.Host, opts.SSHPort, timeout)
		sshOK = len(sshOutcome.Probes) > 0
		if sshOK {
			r.SSHProbes = sshOutcome.Probes
		}
	}

	if !tlsOK && (!opts.SSH || !sshOK) {
		if opts.SSH {
			return nil, fmt.Errorf("scan: all probes failed: tls: %v; ssh: %v",
				probeErrText(tlsErr, tlsOK), probeErrText(sshErr, sshOK))
		}
		return nil, fmt.Errorf("scan: all probes failed: tls: %v", probeErrText(tlsErr, tlsOK))
	}

	// Grades.
	var verdicts []probe.RoleVerdict
	tlsGrade := probe.GradeUnknown
	if tlsOK {
		g, v := gradeTLSFunc(tlsOutcome)
		tlsGrade = g
		verdicts = append(verdicts, v...)
	}
	r.TLSGrade = tlsGrade
	sshGrade := probe.GradeUnknown
	if opts.SSH {
		if sshOK {
			g, v := gradeSSHFunc(sshOutcome)
			sshGrade = g
			verdicts = append(verdicts, v...)
		}
		r.SSHGrade = sshGrade
	}
	r.RoleVerdicts = verdicts
	r.OverallGrade = overallGrade(tlsGrade, sshGrade, opts.SSH)

	// Fingerprint and signature (always signed).
	if err := bundle.Sign(r, opts.SigningKeyPath); err != nil {
		return r, fmt.Errorf("scan: sign result: %w", err)
	}
	if opts.ProofBundleDir != "" {
		if err := bundle.Write(opts.ProofBundleDir, r); err != nil {
			return r, fmt.Errorf("scan: write proof bundle: %w", err)
		}
	}
	return r, nil
}

// overallGrade is the worst of the TLS and SSH grades by severity
// (CLASSICAL-ONLY > SILENT-DOWNGRADE > CLASSICAL-FALLBACK >
// HYBRID-KEX-ONLY > FULL-PQ). If either side is UNKNOWN and the other
// is a real grade, the overall grade is the real grade; if both are
// UNKNOWN, overall is UNKNOWN. When SSH was not requested, the overall
// grade is the TLS grade.
func overallGrade(tlsGrade, sshGrade probe.Grade, sshRequested bool) probe.Grade {
	if !sshRequested {
		return tlsGrade
	}
	if severity[tlsGrade] >= severity[sshGrade] {
		return tlsGrade
	}
	return sshGrade
}

func probeErrText(err error, ok bool) error {
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("no probes returned")
	}
	return nil
}
