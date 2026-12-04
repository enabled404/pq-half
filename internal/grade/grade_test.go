package grade

import (
	"strings"
	"testing"

	"github.com/enabled404/pq-half/internal/probe"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func tlsProbe(id, outcome string, group uint16) probe.TLSProbe {
	p := probe.TLSProbe{ID: id, Outcome: outcome}
	if outcome == "negotiated" {
		p.NegotiatedGroup = group
		p.NegotiatedGroupName = groupName(group)
	}
	if outcome == "hello-retry" {
		p.HelloRetryGroup = group
		p.HelloRetryGroupName = groupName(group)
	}
	if outcome == "alert" {
		p.Alert = 40
		p.AlertDescription = "handshake_failure"
	}
	return p
}

func rsaLeaf() probe.CertInfo {
	return probe.CertInfo{
		Subject:            "CN=localhost",
		Issuer:             "CN=localhost",
		SignatureAlgorithm: "SHA256-RSA",
		PublicKeyAlgorithm: "RSA",
		IsPQ:               false,
	}
}

func mldsaLeaf() probe.CertInfo {
	return probe.CertInfo{
		Subject:            "CN=localhost",
		Issuer:             "CN=localhost",
		SignatureAlgorithm: "ML-DSA-44",
		PublicKeyAlgorithm: "ML-DSA-44",
		IsPQ:               true,
	}
}

func verdictByRole(t *testing.T, verdicts []probe.RoleVerdict, role probe.Role) probe.RoleVerdict {
	t.Helper()
	for _, v := range verdicts {
		if v.Role == role {
			return v
		}
	}
	t.Fatalf("no verdict for role %s in %v", role, verdicts)
	return probe.RoleVerdict{}
}

func checkTLSVerdicts(t *testing.T, verdicts []probe.RoleVerdict, kex, auth, clientAuth, signing string) {
	t.Helper()
	if len(verdicts) != 4 {
		t.Fatalf("want 4 role verdicts, got %d: %v", len(verdicts), verdicts)
	}
	if got := verdictByRole(t, verdicts, probe.RoleKEX).Verdict; got != kex {
		t.Errorf("key-exchange verdict = %q, want %q", got, kex)
	}
	if got := verdictByRole(t, verdicts, probe.RoleServerAuth).Verdict; got != auth {
		t.Errorf("server-authentication verdict = %q, want %q", got, auth)
	}
	if got := verdictByRole(t, verdicts, probe.RoleClientAuth).Verdict; got != clientAuth {
		t.Errorf("client-authentication verdict = %q, want %q", got, clientAuth)
	}
	if got := verdictByRole(t, verdicts, probe.RoleSigning).Verdict; got != signing {
		t.Errorf("signing verdict = %q, want %q", got, signing)
	}
}

// ---------------------------------------------------------------------------
// GradeTLS: every branch of the TLS tree
// ---------------------------------------------------------------------------

func TestGradeTLS(t *testing.T) {
	hybrid := func() probe.TLSOutcome {
		return probe.TLSOutcome{
			Probes: []probe.TLSProbe{
				tlsProbe("P1", "negotiated", 4588),
				tlsProbe("P2", "alert", 0),
				tlsProbe("P3", "negotiated", 4588),
				tlsProbe("P4", "alert", 0),
			},
			CertChain:  []probe.CertInfo{mldsaLeaf()},
			ClientAuth: "NOT-REQUESTED",
		}
	}
	cases := []struct {
		name       string
		mutate     func(*probe.TLSOutcome)
		wantGrade  probe.Grade
		wantKEX    string
		wantAuth   string
		wantClient string
		wantSign   string
	}{
		{
			name: "full-pq",
			mutate: func(o *probe.TLSOutcome) {
				// hybrid() already is FULL-PQ.
			},
			wantGrade: probe.GradeFullPQ, wantKEX: "PQ", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "classical-only: P1 fails, P2 negotiates classical",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[0] = tlsProbe("P1", "alert", 0)
				o.Probes[1] = tlsProbe("P2", "negotiated", 29)
				o.Probes[2] = tlsProbe("P3", "negotiated", 29)
				o.Probes[3] = tlsProbe("P4", "negotiated", 29)
				o.CertChain = []probe.CertInfo{rsaLeaf()}
			},
			wantGrade: probe.GradeClassicalOnly, wantKEX: "CLASSICAL", wantAuth: "CLASSICAL", wantClient: "NOT-REQUESTED", wantSign: "CLASSICAL",
		},
		{
			name: "silent-downgrade: P3 picks classical while hybrid offered first",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[2] = tlsProbe("P3", "negotiated", 29)
				o.CertChain = []probe.CertInfo{rsaLeaf()}
			},
			wantGrade: probe.GradeSilentDowngrade, wantKEX: "PREFERS-CLASSICAL", wantAuth: "CLASSICAL", wantClient: "NOT-REQUESTED", wantSign: "CLASSICAL",
		},
		{
			name: "classical-fallback via P2 succeeding",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[1] = tlsProbe("P2", "negotiated", 29)
			},
			wantGrade: probe.GradeClassicalFallback, wantKEX: "PQ", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "classical-fallback via P4 succeeding",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[3] = tlsProbe("P4", "negotiated", 29)
			},
			wantGrade: probe.GradeClassicalFallback, wantKEX: "PQ", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "hybrid-kex-only: hybrid KEX but classical leaf cert",
			mutate: func(o *probe.TLSOutcome) {
				o.CertChain = []probe.CertInfo{rsaLeaf()}
			},
			wantGrade: probe.GradeHybridKEXOnly, wantKEX: "PQ", wantAuth: "CLASSICAL", wantClient: "NOT-REQUESTED", wantSign: "CLASSICAL",
		},
		{
			name: "hybrid-kex-only: no leaf cert at all (P5 failed)",
			mutate: func(o *probe.TLSOutcome) {
				o.CertChain = nil
				o.ClientAuth = "UNKNOWN"
			},
			wantGrade: probe.GradeHybridKEXOnly, wantKEX: "PQ", wantAuth: "UNKNOWN", wantClient: "UNKNOWN", wantSign: "UNKNOWN",
		},
		{
			name: "full-pq with client-auth required",
			mutate: func(o *probe.TLSOutcome) {
				o.ClientAuth = "REQUIRED"
			},
			wantGrade: probe.GradeFullPQ, wantKEX: "PQ", wantAuth: "PQ", wantClient: "REQUIRED", wantSign: "PQ",
		},
		{
			name: "full-pq via hello-retry: P1 HRR selects hybrid",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[0] = tlsProbe("P1", "hello-retry", 4588)
				o.Probes[2] = tlsProbe("P3", "hello-retry", 4588)
			},
			wantGrade: probe.GradeFullPQ, wantKEX: "PQ", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "silent-downgrade via hello-retry: P3 HRR selects classical",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[2] = tlsProbe("P3", "hello-retry", 29)
				o.CertChain = []probe.CertInfo{rsaLeaf()}
			},
			wantGrade: probe.GradeSilentDowngrade, wantKEX: "PREFERS-CLASSICAL", wantAuth: "CLASSICAL", wantClient: "NOT-REQUESTED", wantSign: "CLASSICAL",
		},
		{
			name: "unknown: P1 failed but P3 picked hybrid (contradiction)",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[0] = tlsProbe("P1", "alert", 0)
				o.Probes[1] = tlsProbe("P2", "negotiated", 29)
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "unknown: P1 and P2 both failed",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[0] = tlsProbe("P1", "alert", 0)
				o.Probes[1] = tlsProbe("P2", "alert", 0)
				o.Probes[2] = tlsProbe("P3", "alert", 0)
				o.Probes[3] = tlsProbe("P4", "negotiated", 29)
				o.CertChain = []probe.CertInfo{rsaLeaf()}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "CLASSICAL", wantClient: "NOT-REQUESTED", wantSign: "CLASSICAL",
		},
		{
			name: "unknown: every probe errored",
			mutate: func(o *probe.TLSOutcome) {
				for i := range o.Probes {
					o.Probes[i] = tlsProbe(o.Probes[i].ID, "transport-error", 0)
					o.Probes[i].Error = "dial tcp: connection refused"
				}
				o.Probes = append(o.Probes, tlsProbe("P5", "transport-error", 0))
				o.CertChain = nil
				o.ClientAuth = "UNKNOWN"
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "UNKNOWN", wantClient: "UNKNOWN", wantSign: "UNKNOWN",
		},
		{
			name: "unknown: P1 negotiated hybrid but P3 negotiated nothing",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[2] = tlsProbe("P3", "alert", 0)
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
		{
			name: "unknown: empty outcome",
			mutate: func(o *probe.TLSOutcome) {
				*o = probe.TLSOutcome{}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "UNKNOWN", wantClient: "UNKNOWN", wantSign: "UNKNOWN",
		},
		{
			name: "unknown: P1 negotiated classical although only hybrid offered (contradiction)",
			mutate: func(o *probe.TLSOutcome) {
				o.Probes[0] = tlsProbe("P1", "negotiated", 29)
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "PQ", wantClient: "NOT-REQUESTED", wantSign: "PQ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := hybrid()
			tc.mutate(&out)
			got, verdicts := GradeTLS(out)
			if got != tc.wantGrade {
				t.Errorf("grade = %q, want %q", got, tc.wantGrade)
			}
			checkTLSVerdicts(t, verdicts, tc.wantKEX, tc.wantAuth, tc.wantClient, tc.wantSign)
		})
	}
}

// TestGradeTLSContradictionDetailNamesTheContradiction checks the
// DESIGN.md section 5 requirement that contradictions name themselves in
// the verdict detail.
func TestGradeTLSContradictionDetailNamesTheContradiction(t *testing.T) {
	out := probe.TLSOutcome{
		Probes: []probe.TLSProbe{
			tlsProbe("P1", "alert", 0),
			tlsProbe("P2", "negotiated", 29),
			tlsProbe("P3", "negotiated", 4588),
			tlsProbe("P4", "alert", 0),
			tlsProbe("P5", "transport-error", 0),
		},
		CertChain:  []probe.CertInfo{mldsaLeaf()},
		ClientAuth: "UNKNOWN",
	}
	got, verdicts := GradeTLS(out)
	if got != probe.GradeUnknown {
		t.Fatalf("grade = %q, want UNKNOWN", got)
	}
	detail := verdictByRole(t, verdicts, probe.RoleKEX).Detail
	if !strings.Contains(detail, "P1 failed but P3 picked hybrid") {
		t.Errorf("KEX detail %q does not name the contradiction", detail)
	}
}

// TestGradeTLSLeafPQBySignatureString checks that a leaf whose IsPQ flag
// is false but whose signature algorithm string is ML-DSA still counts as
// post-quantum (the string is authoritative; the flag is a convenience).
func TestGradeTLSLeafPQBySignatureString(t *testing.T) {
	leaf := mldsaLeaf()
	leaf.IsPQ = false
	out := probe.TLSOutcome{
		Probes: []probe.TLSProbe{
			tlsProbe("P1", "negotiated", 4588),
			tlsProbe("P2", "alert", 0),
			tlsProbe("P3", "negotiated", 4588),
			tlsProbe("P4", "alert", 0),
		},
		CertChain:  []probe.CertInfo{leaf},
		ClientAuth: "NOT-REQUESTED",
	}
	got, _ := GradeTLS(out)
	if got != probe.GradeFullPQ {
		t.Errorf("grade = %q, want FULL-PQ", got)
	}
}

// ---------------------------------------------------------------------------
// GradeSSH: every branch of the SSH tree
// ---------------------------------------------------------------------------

func sshProbe(id, outcome string) probe.SSHProbe {
	return probe.SSHProbe{ID: id, Outcome: outcome}
}

func checkSSHVerdicts(t *testing.T, verdicts []probe.RoleVerdict, kex, auth, clientAuth, signing string) {
	t.Helper()
	if len(verdicts) != 4 {
		t.Fatalf("want 4 role verdicts, got %d: %v", len(verdicts), verdicts)
	}
	if got := verdictByRole(t, verdicts, probe.RoleKEX).Verdict; got != kex {
		t.Errorf("key-exchange verdict = %q, want %q", got, kex)
	}
	if got := verdictByRole(t, verdicts, probe.RoleServerAuth).Verdict; got != auth {
		t.Errorf("server-authentication verdict = %q, want %q", got, auth)
	}
	if got := verdictByRole(t, verdicts, probe.RoleClientAuth).Verdict; got != clientAuth {
		t.Errorf("client-authentication verdict = %q, want %q", got, clientAuth)
	}
	if got := verdictByRole(t, verdicts, probe.RoleSigning).Verdict; got != signing {
		t.Errorf("signing verdict = %q, want %q", got, signing)
	}
}

func TestGradeSSH(t *testing.T) {
	// Base outcome: a server advertising mlkem + mldsa host key, with
	// the ML-KEM KEX completing and the classical KEX failing.
	hybrid := func() probe.SSHOutcome {
		s1 := sshProbe("S1", "advertised")
		s1.ServerKEX = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
		s1.ServerHostKeyAlgos = []string{"ssh-mldsa44-ed25519", "ssh-ed25519"}
		s2 := sshProbe("S2", "negotiated")
		s2.ClientOfferedKEX = []string{"mlkem768x25519-sha256"}
		s2.NegotiatedKEX = "mlkem768x25519-sha256"
		s3 := sshProbe("S3", "failed")
		s3.ClientOfferedHostKeys = []string{"ssh-mldsa44-ed25519", "ssh-ed25519"}
		s3.NegotiatedHostKeyAlgo = "ssh-mldsa44-ed25519" // derived from S1
		s4 := sshProbe("S4", "failed")
		s4.ClientOfferedKEX = []string{"curve25519-sha256"}
		return probe.SSHOutcome{Probes: []probe.SSHProbe{s1, s2, s3, s4}}
	}
	cases := []struct {
		name      string
		mutate    func(*probe.SSHOutcome)
		wantGrade probe.Grade
		wantKEX   string
		wantAuth  string
		wantSign  string
	}{
		{
			name:      "full-pq advertisement-level: derived mldsa host key, S4 failed",
			mutate:    func(o *probe.SSHOutcome) {},
			wantGrade: probe.GradeFullPQ, wantKEX: "PQ", wantAuth: "PQ", wantSign: "ADVERTISED-ONLY",
		},
		{
			name: "full-pq with completed mldsa host-key handshake",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[2].Outcome = "negotiated"
			},
			wantGrade: probe.GradeFullPQ, wantKEX: "PQ", wantAuth: "PQ", wantSign: "PQ",
		},
		{
			name: "classical-only: S1 lists no mlkem KEX",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[0].ServerKEX = []string{"curve25519-sha256"}
				o.Probes[0].ServerHostKeyAlgos = []string{"ssh-ed25519"}
				o.Probes[1].Outcome = "failed"
				o.Probes[1].NegotiatedKEX = ""
				o.Probes[2].NegotiatedHostKeyAlgo = "ssh-ed25519"
				o.Probes[3].Outcome = "negotiated"
				o.Probes[3].NegotiatedKEX = "curve25519-sha256"
				o.Probes[3].NegotiatedHostKeyAlgo = "ssh-ed25519"
			},
			wantGrade: probe.GradeClassicalOnly, wantKEX: "CLASSICAL", wantAuth: "CLASSICAL", wantSign: "CLASSICAL",
		},
		{
			name: "classical-fallback: PQ host key but S4 still succeeds",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[3].Outcome = "negotiated"
				o.Probes[3].NegotiatedKEX = "curve25519-sha256"
			},
			wantGrade: probe.GradeClassicalFallback, wantKEX: "PQ", wantAuth: "PQ", wantSign: "ADVERTISED-ONLY",
		},
		{
			name: "silent-downgrade: S3 negotiated classical while mldsa offered first",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[2].Outcome = "negotiated"
				o.Probes[2].NegotiatedHostKeyAlgo = "ssh-ed25519"
				o.Probes[3].Outcome = "negotiated"
				o.Probes[3].NegotiatedKEX = "curve25519-sha256"
			},
			wantGrade: probe.GradeSilentDowngrade, wantKEX: "PQ", wantAuth: "CLASSICAL", wantSign: "CLASSICAL",
		},
		{
			name: "hybrid-kex-only: S3 not run, classical host key negotiated by S2",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[2].Outcome = "failed"
				o.Probes[2].NegotiatedHostKeyAlgo = ""
				o.Probes[2].ClientOfferedHostKeys = nil
				o.Probes[1].NegotiatedHostKeyAlgo = "ssh-ed25519"
			},
			wantGrade: probe.GradeHybridKEXOnly, wantKEX: "PQ", wantAuth: "CLASSICAL", wantSign: "CLASSICAL",
		},
		{
			name: "hybrid-kex-only: S3 inconclusive, no negotiated host key",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[2].Outcome = "failed"
				o.Probes[2].NegotiatedHostKeyAlgo = ""
				o.Probes[2].ClientOfferedHostKeys = nil
				o.Probes[0].ServerHostKeyAlgos = []string{"ssh-ed25519"}
			},
			wantGrade: probe.GradeHybridKEXOnly, wantKEX: "PQ", wantAuth: "CLASSICAL", wantSign: "CLASSICAL",
		},
		{
			name: "unknown: S1 did not produce a KEX list",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[0].Outcome = "transport-error"
				o.Probes[0].ServerKEX = nil
				o.Probes[0].ServerHostKeyAlgos = nil
				o.Probes[0].Error = "dial tcp: connection refused"
				o.Probes[2].NegotiatedHostKeyAlgo = ""
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "UNKNOWN", wantSign: "NOT-PROBED",
		},
		{
			name: "unknown: every probe errored",
			mutate: func(o *probe.SSHOutcome) {
				for i := range o.Probes {
					o.Probes[i].Outcome = "transport-error"
					o.Probes[i].Error = "dial tcp: connection refused"
					o.Probes[i].ServerKEX = nil
					o.Probes[i].ServerHostKeyAlgos = nil
					o.Probes[i].NegotiatedHostKeyAlgo = ""
					o.Probes[i].NegotiatedKEX = ""
				}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "UNKNOWN", wantSign: "NOT-PROBED",
		},
		{
			name: "unknown: empty outcome",
			mutate: func(o *probe.SSHOutcome) {
				*o = probe.SSHOutcome{}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "UNKNOWN", wantSign: "NOT-PROBED",
		},
		{
			name: "unknown: S2 negotiated mlkem but S1 does not advertise it (contradiction)",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[0].ServerKEX = []string{"curve25519-sha256"}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "PQ", wantSign: "ADVERTISED-ONLY",
		},
		{
			name: "unknown: negotiated mldsa host key but S1 does not advertise it (contradiction)",
			mutate: func(o *probe.SSHOutcome) {
				o.Probes[0].ServerHostKeyAlgos = []string{"ssh-ed25519"}
			},
			wantGrade: probe.GradeUnknown, wantKEX: "UNKNOWN", wantAuth: "PQ", wantSign: "ADVERTISED-ONLY",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := hybrid()
			tc.mutate(&out)
			got, verdicts := GradeSSH(out)
			if got != tc.wantGrade {
				t.Errorf("grade = %q, want %q", got, tc.wantGrade)
			}
			// SSH client-authentication is always NOT-PROBED in v1.
			checkSSHVerdicts(t, verdicts, tc.wantKEX, tc.wantAuth, "NOT-PROBED", tc.wantSign)
		})
	}
}

// TestGradeSSHFullPQMarker checks the DESIGN.md section 5 requirement
// that an advertisement-level SSH FULL-PQ grade marks
// ssh_full_pq_handshake_completed: false in the role verdict detail.
func TestGradeSSHFullPQMarker(t *testing.T) {
	s1 := sshProbe("S1", "advertised")
	s1.ServerKEX = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
	s1.ServerHostKeyAlgos = []string{"ssh-mldsa44-ed25519", "ssh-ed25519"}
	s2 := sshProbe("S2", "failed") // raw KEXINIT server: no completed KEX
	s3 := sshProbe("S3", "failed")
	s3.ClientOfferedHostKeys = []string{"ssh-mldsa44-ed25519", "ssh-ed25519"}
	s3.NegotiatedHostKeyAlgo = "ssh-mldsa44-ed25519" // derived from S1
	s3.Error = "note: negotiated host-key algorithm derived from S1 advertisement intersected with client offer per RFC 4253 section 7.1; handshake not completed (x/crypto/ssh v0.59.0 does not support ssh-mldsa44-ed25519)"
	s4 := sshProbe("S4", "failed")
	out := probe.SSHOutcome{Probes: []probe.SSHProbe{s1, s2, s3, s4}}

	got, verdicts := GradeSSH(out)
	if got != probe.GradeFullPQ {
		t.Fatalf("grade = %q, want FULL-PQ", got)
	}
	for _, role := range []probe.Role{probe.RoleServerAuth, probe.RoleSigning} {
		detail := verdictByRole(t, verdicts, role).Detail
		if !strings.Contains(detail, "ssh_full_pq_handshake_completed: false") {
			t.Errorf("role %s detail %q lacks the ssh_full_pq_handshake_completed: false marker", role, detail)
		}
	}
	if got := verdictByRole(t, verdicts, probe.RoleSigning).Verdict; got != "ADVERTISED-ONLY" {
		t.Errorf("signing verdict = %q, want ADVERTISED-ONLY", got)
	}
}

// TestGradeSSHClientAuthAlwaysNotProbed checks the DESIGN.md section 5
// rule that SSH client-authentication is NOT-PROBED, never a pass,
// across every grade.
func TestGradeSSHClientAuthAlwaysNotProbed(t *testing.T) {
	s1 := sshProbe("S1", "advertised")
	s1.ServerKEX = []string{"curve25519-sha256"}
	s1.ServerHostKeyAlgos = []string{"ssh-ed25519"}
	s4 := sshProbe("S4", "negotiated")
	s4.NegotiatedKEX = "curve25519-sha256"
	s4.NegotiatedHostKeyAlgo = "ssh-ed25519"
	out := probe.SSHOutcome{Probes: []probe.SSHProbe{s1, sshProbe("S2", "failed"), sshProbe("S3", "failed"), s4}}
	_, verdicts := GradeSSH(out)
	v := verdictByRole(t, verdicts, probe.RoleClientAuth)
	if v.Verdict != "NOT-PROBED" {
		t.Errorf("client-auth verdict = %q, want NOT-PROBED", v.Verdict)
	}
	if !strings.Contains(v.Detail, "v1 does not attempt SSH user authentication") {
		t.Errorf("client-auth detail %q lacks the required reason", v.Detail)
	}
}
