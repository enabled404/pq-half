package scan

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/enabled404/pq-half/internal/bundle"
	"github.com/enabled404/pq-half/internal/probe"
)

// The stubs below stand in for the teammate-owned tlsprobe and grade
// packages, which were not present when these tests were written. They
// live only in this test file; production code in wiring.go calls the
// real implementations.

// installStubs replaces the prober/grading variables with stubs whose
// grades are controlled by the caller. It restores the originals on
// cleanup.
func installStubs(t *testing.T, tlsGrade, sshGrade probe.Grade, tlsErr error) {
	t.Helper()
	oldProbe, oldGTLS, oldGSSH := probeTLSFunc, gradeTLSFunc, gradeSSHFunc
	t.Cleanup(func() {
		probeTLSFunc, gradeTLSFunc, gradeSSHFunc = oldProbe, oldGTLS, oldGSSH
	})
	probeTLSFunc = func(ctx context.Context, host string, port int, timeout time.Duration) (probe.TLSOutcome, error) {
		if tlsErr != nil {
			return probe.TLSOutcome{}, tlsErr
		}
		return probe.TLSOutcome{
			Probes: []probe.TLSProbe{
				{ID: "P1", Name: "hybrid-only", Outcome: "negotiated",
					OfferedGroupNames:   []string{"X25519MLKEM768"},
					NegotiatedGroupName: "X25519MLKEM768", ClientHelloSHA256: "aa"},
			},
			CertChain: []probe.CertInfo{
				{Subject: "CN=stub", SignatureAlgorithm: "ML-DSA-44", IsPQ: true},
			},
			ClientAuth: "NOT-REQUESTED",
		}, nil
	}
	gradeTLSFunc = func(o probe.TLSOutcome) (probe.Grade, []probe.RoleVerdict) {
		return tlsGrade, []probe.RoleVerdict{
			{Role: probe.RoleKEX, Verdict: "PQ", Detail: "stub TLS verdict",
				Evidence: []string{"P1 negotiated X25519MLKEM768"}},
		}
	}
	gradeSSHFunc = func(o probe.SSHOutcome) (probe.Grade, []probe.RoleVerdict) {
		return sshGrade, []probe.RoleVerdict{
			{Role: probe.RoleKEX, Verdict: "PQ", Detail: "stub SSH verdict",
				Evidence: []string{"S2 negotiated mlkem768x25519-sha256"}},
		}
	}
}

func baseOptions(t *testing.T) Options {
	t.Helper()
	return Options{
		Host:           "127.0.0.1",
		Port:           443,
		SSH:            false,
		SSHPort:        22,
		Timeout:        2 * time.Second,
		SigningKeyPath: filepath.Join(t.TempDir(), "signing.key"),
	}
}

func TestRunTLSOnly(t *testing.T) {
	installStubs(t, probe.GradeFullPQ, probe.GradeUnknown, nil)
	r, err := Run(context.Background(), baseOptions(t))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if r.Tool != "pq-half" || r.ToolVersion != Version {
		t.Errorf("tool = %q %q, want pq-half %s", r.Tool, r.ToolVersion, Version)
	}
	if r.TLSGrade != probe.GradeFullPQ || r.OverallGrade != probe.GradeFullPQ {
		t.Errorf("grades tls=%s overall=%s, want FULL-PQ/FULL-PQ", r.TLSGrade, r.OverallGrade)
	}
	if r.SSHGrade != "" {
		t.Errorf("SSHGrade = %q, want empty when SSH not requested", r.SSHGrade)
	}
	if len(r.SSHProbes) != 0 {
		t.Errorf("SSHProbes = %d, want 0", len(r.SSHProbes))
	}
	if r.StartedAt == "" {
		t.Error("StartedAt empty")
	}
	if _, err := time.Parse(time.RFC3339, r.StartedAt); err != nil {
		t.Errorf("StartedAt %q is not RFC 3339: %v", r.StartedAt, err)
	}
	if r.Fingerprint == "" || r.Signature == "" || r.SignerPublicKey == "" {
		t.Error("result is not signed (fingerprint/signature/signer_public_key)")
	}
	if len(r.RoleVerdicts) != 1 {
		t.Errorf("RoleVerdicts = %d, want 1 (TLS only)", len(r.RoleVerdicts))
	}
}

func TestRunOverallGradeWorstWins(t *testing.T) {
	cases := []struct {
		name     string
		tlsGrade probe.Grade
		sshGrade probe.Grade
		ssh      bool
		want     probe.Grade
	}{
		{"tls full-pq, ssh classical-only", probe.GradeFullPQ, probe.GradeClassicalOnly, true, probe.GradeClassicalOnly},
		{"tls hybrid, ssh silent-downgrade", probe.GradeHybridKEXOnly, probe.GradeSilentDowngrade, true, probe.GradeSilentDowngrade},
		{"tls classical-fallback, ssh hybrid", probe.GradeClassicalFallback, probe.GradeHybridKEXOnly, true, probe.GradeClassicalFallback},
		{"tls unknown, ssh full-pq", probe.GradeUnknown, probe.GradeFullPQ, true, probe.GradeFullPQ},
		{"tls full-pq, ssh unknown", probe.GradeFullPQ, probe.GradeUnknown, true, probe.GradeFullPQ},
		{"both unknown", probe.GradeUnknown, probe.GradeUnknown, true, probe.GradeUnknown},
		{"ssh not requested", probe.GradeHybridKEXOnly, probe.GradeUnknown, false, probe.GradeHybridKEXOnly},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			installStubs(t, c.tlsGrade, c.sshGrade, nil)
			opts := baseOptions(t)
			opts.SSH = c.ssh
			// SSH probes run against 127.0.0.1:22 in these tests; the
			// prober records failures, but grading uses the stub, so
			// the grade assertions below still hold. To keep the run
			// fast and hermetic, point SSH at a closed port: the
			// probes fail fast and the stub grade is what matters.
			opts.SSHPort = 1
			r, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if r.OverallGrade != c.want {
				t.Errorf("OverallGrade = %s, want %s (tls %s, ssh %s)",
					r.OverallGrade, c.want, r.TLSGrade, r.SSHGrade)
			}
		})
	}
}

func TestOverallGradeUnit(t *testing.T) {
	if got := overallGrade(probe.GradeFullPQ, probe.GradeClassicalOnly, true); got != probe.GradeClassicalOnly {
		t.Errorf("overallGrade = %s", got)
	}
	if got := overallGrade(probe.GradeUnknown, probe.GradeUnknown, true); got != probe.GradeUnknown {
		t.Errorf("overallGrade = %s", got)
	}
	if got := overallGrade(probe.GradeSilentDowngrade, probe.GradeFullPQ, false); got != probe.GradeSilentDowngrade {
		t.Errorf("overallGrade without SSH = %s", got)
	}
}

func TestRunWritesBundle(t *testing.T) {
	installStubs(t, probe.GradeHybridKEXOnly, probe.GradeHybridKEXOnly, nil)
	dir := t.TempDir()
	opts := baseOptions(t)
	opts.ProofBundleDir = filepath.Join(dir, "bundle")
	r, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, err := bundle.Verify(opts.ProofBundleDir)
	if err != nil {
		t.Fatalf("bundle.Verify: %v", err)
	}
	if got.Fingerprint != r.Fingerprint {
		t.Errorf("bundle fingerprint = %s, want %s", got.Fingerprint, r.Fingerprint)
	}
	if got.OverallGrade != r.OverallGrade {
		t.Errorf("bundle grade = %s, want %s", got.OverallGrade, r.OverallGrade)
	}
}

func TestRunAllProbesFail(t *testing.T) {
	installStubs(t, probe.GradeUnknown, probe.GradeUnknown, errors.New("dial tcp: connection refused"))
	if _, err := Run(context.Background(), baseOptions(t)); err == nil {
		t.Error("Run with failing TLS prober: want error, got nil")
	}
}

func TestRunInvalidOptions(t *testing.T) {
	installStubs(t, probe.GradeFullPQ, probe.GradeFullPQ, nil)
	for _, opts := range []Options{
		{Host: "", Port: 443},
		{Host: "example.test", Port: 0},
		{Host: "example.test", Port: 443, SSH: true, SSHPort: 70000},
	} {
		if _, err := Run(context.Background(), opts); err == nil {
			t.Errorf("Run(%+v): want error, got nil", opts)
		}
	}
}
