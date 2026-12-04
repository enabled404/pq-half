// Package lab is the pq-half ground-truth lab (DESIGN.md section 8).
//
// Each case spins up a lab server with a known post-quantum configuration
// on 127.0.0.1 with an ephemeral port, runs the real prober against it
// (tlsprobe / sshprobe) and the real grader (grade), and asserts the
// expected grade and per-role verdicts. The lab is the contract check:
// if a case fails, either the prober, the grader, or the lab server is
// wrong, and the case Detail says which evidence disagreed.
//
// Run("") runs every case. Run("full-pq") runs the cases whose name
// contains the filter substring.
package lab

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/grade"
	"github.com/enabled404/pq-half/internal/probe"
	"github.com/enabled404/pq-half/internal/sshprobe"
	"github.com/enabled404/pq-half/internal/tlsprobe"
)

// Report is the result of a lab run: one CaseResult per case executed.
type Report struct {
	Cases []CaseResult
}

// CaseResult is one lab case's outcome. Pass is true only when the grade
// the real prober+grader produced matches Expected AND every expected
// per-role verdict matches. Detail is a one-paragraph summary of the
// evidence (negotiated groups, certificate algorithm, KEX lists) plus,
// on failure, exactly what disagreed.
type CaseResult struct {
	Name     string // e.g. "lab-full-pq"
	Expected probe.Grade
	Got      probe.Grade
	Pass     bool
	Detail   string
}

// probeTimeout is the per-probe timeout used for every lab probe. It
// matches the CLI default (DESIGN.md section 3); lab servers answer on
// loopback, so probes normally finish in milliseconds.
const probeTimeout = 10 * time.Second

// labCase is one ground-truth case: the server configuration, the
// expected grade and per-role verdicts, and the runner that produces the
// actual grade and verdicts.
type labCase struct {
	name     string
	expected probe.Grade
	verdicts map[probe.Role]string
	// detailSuffix is appended verbatim to the case Detail (used for
	// caveats that belong to the case, e.g. advertisement-level only).
	detailSuffix string
	run          func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error)
}

// Run runs the lab cases whose name contains filter (every case when
// filter is ""). It returns an error only when no case matches the
// filter or a case cannot be set up at all; a grade or verdict mismatch
// is reported as Pass=false on the case, not as an error.
func Run(filter string) (Report, error) {
	var selected []labCase
	for _, c := range allCases() {
		if filter == "" || strings.Contains(c.name, filter) {
			selected = append(selected, c)
		}
	}
	if len(selected) == 0 {
		return Report{}, fmt.Errorf("lab: no cases match filter %q", filter)
	}
	rep := Report{}
	for _, c := range selected {
		cr := CaseResult{Name: c.name, Expected: c.expected, Got: probe.GradeUnknown}
		got, verdicts, detail, err := c.run(context.Background())
		if err != nil {
			cr.Detail = fmt.Sprintf("probe error: %v", err)
			rep.Cases = append(rep.Cases, cr)
			continue
		}
		cr.Got = got
		mismatches := verdictMismatches(verdicts, c.verdicts)
		cr.Pass = got == c.expected && len(mismatches) == 0
		parts := []string{detail}
		if c.detailSuffix != "" {
			parts = append(parts, c.detailSuffix)
		}
		if got != c.expected {
			parts = append(parts, fmt.Sprintf("grade mismatch: got %s, want %s", got, c.expected))
		}
		if len(mismatches) > 0 {
			parts = append(parts, "verdict mismatches: "+strings.Join(mismatches, "; "))
		}
		cr.Detail = strings.Join(parts, "; ")
		rep.Cases = append(rep.Cases, cr)
	}
	return rep, nil
}

// verdictMismatches compares the grader's verdicts against the expected
// map. Roles absent from the expected map are not checked; roles present
// in the map but missing or different in the result are reported.
func verdictMismatches(got []probe.RoleVerdict, want map[probe.Role]string) []string {
	byRole := make(map[probe.Role]string, len(got))
	for _, v := range got {
		byRole[v.Role] = v.Verdict
	}
	var bad []string
	for role, w := range want {
		g, ok := byRole[role]
		if !ok {
			bad = append(bad, fmt.Sprintf("role %s: missing (want %s)", role, w))
			continue
		}
		if g != w {
			bad = append(bad, fmt.Sprintf("role %s: got %s, want %s", role, g, w))
		}
	}
	return bad
}

// allCases is the full ground-truth table (DESIGN.md section 8).
func allCases() []labCase {
	tlsVerdicts := func(kex, auth, signing string) map[probe.Role]string {
		return map[probe.Role]string{
			probe.RoleKEX:        kex,
			probe.RoleServerAuth: auth,
			probe.RoleSigning:    signing,
			probe.RoleClientAuth: "NOT-REQUESTED",
		}
	}
	sshVerdicts := func(kex, auth, signing string) map[probe.Role]string {
		return map[probe.Role]string{
			probe.RoleKEX:        kex,
			probe.RoleServerAuth: auth,
			probe.RoleSigning:    signing,
			// v1 does not attempt SSH user authentication (DESIGN.md
			// section 5); the role is NOT-PROBED, not a pass.
			probe.RoleClientAuth: "NOT-PROBED",
		}
	}
	return []labCase{
		{
			name:     "lab-classical",
			expected: probe.GradeClassicalOnly,
			verdicts: tlsVerdicts("CLASSICAL", "CLASSICAL", "CLASSICAL"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runTLSCase(ctx, func(cert tls.Certificate) (*TLSServer, error) {
					return StartTLSServer(cert, []tls.CurveID{tls.X25519}, tls.VersionTLS12)
				}, false)
			},
		},
		{
			name:     "lab-hybrid-kex",
			expected: probe.GradeHybridKEXOnly,
			verdicts: tlsVerdicts("PQ", "CLASSICAL", "CLASSICAL"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runTLSCase(ctx, func(cert tls.Certificate) (*TLSServer, error) {
					return StartTLSServer(cert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS12)
				}, false)
			},
		},
		{
			name:     "lab-silent-downgrade",
			expected: probe.GradeSilentDowngrade,
			verdicts: tlsVerdicts("PREFERS-CLASSICAL", "CLASSICAL", "CLASSICAL"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				// The server negotiates hybrid when only hybrid is
				// offered (P1) but picks classical whenever classical
				// is also offered (P3). A static CurvePreferences
				// list cannot express this on Go 1.27.4 stdlib (see
				// StartPreferClassicalTLSServer); the observable
				// behaviour is what the case asserts.
				return runTLSCase(ctx, func(cert tls.Certificate) (*TLSServer, error) {
					return StartPreferClassicalTLSServer(cert, tls.VersionTLS12)
				}, false)
			},
		},
		{
			name:     "lab-classical-fallback",
			expected: probe.GradeClassicalFallback,
			verdicts: tlsVerdicts("PQ", "PQ", "PQ"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runTLSCase(ctx, func(cert tls.Certificate) (*TLSServer, error) {
					return StartTLSServer(cert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS12)
				}, true)
			},
		},
		{
			name:     "lab-full-pq",
			expected: probe.GradeFullPQ,
			verdicts: tlsVerdicts("PQ", "PQ", "PQ"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runTLSCase(ctx, func(cert tls.Certificate) (*TLSServer, error) {
					return StartTLSServer(cert, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
				}, true)
			},
		},
		{
			name:     "lab-ssh-classical",
			expected: probe.GradeClassicalOnly,
			verdicts: sshVerdicts("CLASSICAL", "CLASSICAL", "CLASSICAL"),
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runSSHCase(ctx, []string{"curve25519-sha256"}, false, false)
			},
		},
		{
			name:     "lab-ssh-hybrid-kex",
			expected: probe.GradeHybridKEXOnly,
			verdicts: sshVerdicts("PQ", "CLASSICAL", "CLASSICAL"),
			// Without the S3b preference probe the grade tree
			// (DESIGN.md section 5, SSH rule 4) yields
			// HYBRID-KEX-ONLY. The S3b probe is dropped from the
			// outcome before grading; see dropS3bProbe.
			detailSuffix: "S3b preference probe excluded from grading",
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runSSHCase(ctx, []string{"mlkem768x25519-sha256", "curve25519-sha256"}, false, true)
			},
		},
		{
			name:     "lab-ssh-hybrid-kex-s3b",
			expected: probe.GradeSilentDowngrade,
			verdicts: sshVerdicts("PQ", "CLASSICAL", "CLASSICAL"),
			// With S3b run, the same server grades
			// SILENT-DOWNGRADE: the S3b dial offers
			// ssh-mldsa44-ed25519 first and the server negotiates
			// the classical ssh-ed25519 host key (DESIGN.md
			// section 5, SSH rule 4). The KEX itself still
			// negotiates mlkem, so the key-exchange verdict stays PQ.
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runSSHCase(ctx, []string{"mlkem768x25519-sha256", "curve25519-sha256"}, false, false)
			},
		},
		{
			name:     "lab-ssh-full-pq",
			expected: probe.GradeFullPQ,
			verdicts: sshVerdicts("PQ", "PQ", "ADVERTISED-ONLY"),
			// Advertisement-level only (DESIGN.md section 5 note):
			// the server sends one KEXINIT advertising
			// mlkem768x25519-sha256 and ssh-mldsa44-ed25519 and
			// never completes a handshake. x/crypto/ssh cannot
			// complete a handshake with an ssh-mldsa44-ed25519
			// host key in v1, so no completed handshake is claimed.
			detailSuffix: "advertisement-level only: ssh_full_pq_handshake_completed=false, the handshake was not completed",
			run: func(ctx context.Context) (probe.Grade, []probe.RoleVerdict, string, error) {
				return runSSHCase(ctx, nil, true, false)
			},
		},
	}
}

// runTLSCase starts a TLS lab server with start (which builds the server
// for the given certificate), runs the real TLS prober against it, and
// grades the outcome.
func runTLSCase(ctx context.Context, start func(cert tls.Certificate) (*TLSServer, error), pqCert bool) (probe.Grade, []probe.RoleVerdict, string, error) {
	var cert tls.Certificate
	var err error
	if pqCert {
		cert, err = GenerateMLDSACert()
	} else {
		cert, err = GenerateRSACert()
	}
	if err != nil {
		return probe.GradeUnknown, nil, "", fmt.Errorf("generate test cert: %w", err)
	}
	srv, err := start(cert)
	if err != nil {
		return probe.GradeUnknown, nil, "", fmt.Errorf("start TLS lab server: %w", err)
	}
	defer srv.Close()
	out, err := tlsprobe.ProbeTLS(ctx, "127.0.0.1", srv.Port, probeTimeout)
	if err != nil {
		return probe.GradeUnknown, nil, "", fmt.Errorf("ProbeTLS: %w", err)
	}
	g, verdicts := grade.GradeTLS(out)
	return g, verdicts, summarizeTLS(out), nil
}

// runSSHCase starts an SSH lab server, runs the real SSH prober against
// it, and grades the outcome. When rawKEXINIT is true the server is the
// KEXINIT-only advertisement server (lab-ssh-full-pq). When dropS3b is
// true the S3b preference probe is removed from the outcome before
// grading (lab-ssh-hybrid-kex).
func runSSHCase(ctx context.Context, kex []string, rawKEXINIT, dropS3b bool) (probe.Grade, []probe.RoleVerdict, string, error) {
	var srv *SSHServer
	var err error
	if rawKEXINIT {
		srv, err = StartRawKEXINITServer(
			[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
			[]string{"ssh-mldsa44-ed25519", "ssh-ed25519"},
		)
	} else {
		srv, err = StartSSHServer(kex)
	}
	if err != nil {
		return probe.GradeUnknown, nil, "", fmt.Errorf("start SSH lab server: %w", err)
	}
	defer srv.Close()
	out, err := sshprobe.ProbeSSH(ctx, "127.0.0.1", srv.Port, probeTimeout)
	if err != nil {
		return probe.GradeUnknown, nil, "", fmt.Errorf("ProbeSSH: %w", err)
	}
	detail := summarizeSSH(out)
	if dropS3b {
		var dropped int
		out, dropped = dropS3bProbe(out)
		detail += fmt.Sprintf("; dropped %d S3b probe(s) before grading", dropped)
	}
	g, verdicts := grade.GradeSSH(out)
	return g, verdicts, detail, nil
}

// dropS3bProbe removes the S3b preference dial from an SSH outcome: the
// S3 probe that offered more than one host-key algorithm (the (b) dial
// offers [ssh-mldsa44-ed25519, ssh-ed25519]; the (a) dial offers exactly
// one). The S3b probe is the only one that can trigger the
// SILENT-DOWNGRADE branch of the SSH grade tree, so grading without it
// is what distinguishes HYBRID-KEX-ONLY from SILENT-DOWNGRADE for a
// server with a classical host key (DESIGN.md section 5, SSH rule 4).
func dropS3bProbe(out probe.SSHOutcome) (probe.SSHOutcome, int) {
	kept := make([]probe.SSHProbe, 0, len(out.Probes))
	dropped := 0
	for _, p := range out.Probes {
		if p.ID == "S3" && len(p.ClientOfferedHostKeys) > 1 {
			dropped++
			continue
		}
		kept = append(kept, p)
	}
	out.Probes = kept
	return out, dropped
}

// summarizeTLS renders the probe evidence for a TLS case Detail in one
// line: what each raw probe negotiated and what the certificate chain
// showed.
func summarizeTLS(out probe.TLSOutcome) string {
	byID := make(map[string]probe.TLSProbe, len(out.Probes))
	for _, p := range out.Probes {
		byID[p.ID] = p
	}
	group := func(id string) string {
		p, ok := byID[id]
		if !ok {
			return "not-run"
		}
		if p.NegotiatedGroupName != "" {
			return p.NegotiatedGroupName
		}
		if p.HelloRetryGroupName != "" {
			return "hrr:" + p.HelloRetryGroupName
		}
		if p.Outcome == "alert" {
			return fmt.Sprintf("alert(%d)", p.Alert)
		}
		if p.Error != "" {
			return "error"
		}
		return p.Outcome
	}
	cert := "no-cert"
	if len(out.CertChain) > 0 {
		leaf := out.CertChain[0]
		cert = leaf.SignatureAlgorithm
		if leaf.IsPQ {
			cert += " (PQ)"
		}
	}
	return fmt.Sprintf("P1=%s P2=%s P3=%s P4=%s cert=%s client-auth=%s",
		group("P1"), group("P2"), group("P3"), group("P4"), cert, out.ClientAuth)
}

// summarizeSSH renders the probe evidence for an SSH case Detail in one
// line: what the server advertised and what each dial negotiated.
func summarizeSSH(out probe.SSHOutcome) string {
	byID := make(map[string][]probe.SSHProbe, len(out.Probes))
	for _, p := range out.Probes {
		byID[p.ID] = append(byID[p.ID], p)
	}
	advertised := "not-run"
	if s1, ok := byID["S1"]; ok && len(s1) > 0 {
		advertised = fmt.Sprintf("kex=[%s] hostkeys=[%s]",
			strings.Join(s1[0].ServerKEX, ","),
			strings.Join(s1[0].ServerHostKeyAlgos, ","))
	}
	negotiated := func(id string) string {
		probes, ok := byID[id]
		if !ok || len(probes) == 0 {
			return "not-run"
		}
		var parts []string
		for _, p := range probes {
			if p.NegotiatedKEX != "" || p.NegotiatedHostKeyAlgo != "" {
				parts = append(parts, strings.TrimSpace(p.NegotiatedKEX+" "+p.NegotiatedHostKeyAlgo))
			} else if p.Error != "" {
				parts = append(parts, "failed")
			} else {
				parts = append(parts, p.Outcome)
			}
		}
		return strings.Join(parts, "/")
	}
	return fmt.Sprintf("S1 %s; S2=%s S3=%s S4=%s",
		advertised, negotiated("S2"), negotiated("S3"), negotiated("S4"))
}
