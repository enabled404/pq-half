// Package grade implements the pq-half grade decision trees (DESIGN.md
// section 5) for TLS and SSH, plus the per-role verdicts. It depends only
// on the shared probe types; it never performs network I/O.
//
// NOTE: this file replaces the temporary stub that used to live here
// (which referenced tlsprobe.TLSOutcome / sshprobe.SSHOutcome types that
// do not exist). The public signatures follow the task contract and the
// wiring in internal/scan/wiring.go: GradeTLS takes probe.TLSOutcome,
// GradeSSH takes probe.SSHOutcome (sshprobe.SSHOutcome is an alias for
// the same type).
package grade

import (
	"fmt"
	"strings"

	"github.com/enabled404/pq-half/internal/probe"
)

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// groupName mirrors tlsprobe.GroupName (same DESIGN.md section 3 table)
// so this package does not depend on the prober.
func groupName(id uint16) string {
	switch id {
	case 29:
		return "X25519"
	case 23:
		return "secp256r1"
	case 24:
		return "secp384r1"
	case 25:
		return "secp521r1"
	case 4588:
		return "X25519MLKEM768"
	case 4587:
		return "SecP256r1MLKEM768"
	case 4589:
		return "SecP384r1MLKEM1024"
	case 514:
		return "MLKEM1024"
	default:
		return fmt.Sprintf("unknown(0x%04x)", id)
	}
}

func isHybridGroup(id uint16) bool {
	switch id {
	case 4588, 4587, 4589, 514:
		return true
	default:
		return false
	}
}

func isClassicalGroup(id uint16) bool {
	switch id {
	case 29, 23, 24, 25:
		return true
	default:
		return false
	}
}

// isPQSignatureAlgorithm reports whether a signature algorithm string (as
// Go reports it, e.g. "ML-DSA-44") is a NIST PQC algorithm or a hybrid
// composite carrying one.
func isPQSignatureAlgorithm(sigAlg string) bool {
	upper := strings.ToUpper(sigAlg)
	for _, marker := range []string{"ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "DILITHIUM", "SPHINCS"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// TLS grading (DESIGN.md section 5, TLS tree)
// ---------------------------------------------------------------------------

func tlsProbeByID(o probe.TLSOutcome, id string) *probe.TLSProbe {
	for i := range o.Probes {
		if o.Probes[i].ID == id {
			return &o.Probes[i]
		}
	}
	return nil
}

// tlsNegotiatedGroup returns the group a probe negotiated: the
// ServerHello key_share group for outcome "negotiated", the HRR
// selected_group for outcome "hello-retry", and 0 otherwise.
func tlsNegotiatedGroup(p *probe.TLSProbe) uint16 {
	if p == nil {
		return 0
	}
	switch p.Outcome {
	case "negotiated":
		return p.NegotiatedGroup
	case "hello-retry":
		return p.HelloRetryGroup
	default:
		return 0
	}
}

// tlsSucceeded reports whether the probe completed a negotiation: a
// ServerHello or HelloRetryRequest was received. Alerts, transport
// errors, and timeouts are failures, as is a probe that never ran.
func tlsSucceeded(p *probe.TLSProbe) bool {
	return p != nil && (p.Outcome == "negotiated" || p.Outcome == "hello-retry")
}

func tlsFailed(p *probe.TLSProbe) bool { return !tlsSucceeded(p) }

func tlsNegotiatedHybrid(p *probe.TLSProbe) bool {
	return isHybridGroup(tlsNegotiatedGroup(p))
}

func tlsNegotiatedClassical(p *probe.TLSProbe) bool {
	return isClassicalGroup(tlsNegotiatedGroup(p))
}

// describeTLSProbe renders one probe as a short evidence fragment.
func describeTLSProbe(p *probe.TLSProbe) string {
	if p == nil {
		return "not run"
	}
	switch p.Outcome {
	case "negotiated":
		if p.NegotiatedGroup != 0 {
			return fmt.Sprintf("negotiated %s", groupName(p.NegotiatedGroup))
		}
		return fmt.Sprintf("negotiated TLS 0x%04x", p.NegotiatedVersion)
	case "hello-retry":
		if p.HelloRetryGroup != 0 {
			return fmt.Sprintf("hello-retry selected %s", groupName(p.HelloRetryGroup))
		}
		return "hello-retry"
	case "alert":
		return fmt.Sprintf("alert %s (%d)", p.AlertDescription, p.Alert)
	case "timeout":
		return "timeout"
	case "transport-error":
		if p.Error != "" {
			return "transport-error: " + p.Error
		}
		return "transport-error"
	default:
		if p.Error != "" {
			return p.Outcome + ": " + p.Error
		}
		return p.Outcome
	}
}

// tlsContradictions returns every contradiction in the TLS evidence
// (DESIGN.md section 5 step 4). Contradictions outrank the tree: a
// contradictory outcome is UNKNOWN, never a real grade.
func tlsContradictions(p1, p2, p3, p4, p5 *probe.TLSProbe) []string {
	var out []string
	if tlsFailed(p1) && tlsFailed(p2) && tlsFailed(p3) && tlsFailed(p4) && tlsFailed(p5) {
		out = append(out, "every probe errored")
	}
	if tlsFailed(p1) && tlsFailed(p2) {
		out = append(out, "P1 and P2 both failed")
	}
	if tlsFailed(p1) && tlsNegotiatedHybrid(p3) {
		out = append(out, "P1 failed but P3 picked hybrid")
	}
	if tlsNegotiatedClassical(p1) {
		out = append(out, fmt.Sprintf("P1 negotiated classical group %s although only X25519MLKEM768 was offered", groupName(tlsNegotiatedGroup(p1))))
	}
	if tlsNegotiatedHybrid(p2) {
		out = append(out, fmt.Sprintf("P2 negotiated hybrid group %s although only X25519 was offered", groupName(tlsNegotiatedGroup(p2))))
	}
	return out
}

func tlsLeafCert(chain []probe.CertInfo) *probe.CertInfo {
	if len(chain) == 0 {
		return nil
	}
	return &chain[0]
}

func tlsLeafIsPQ(chain []probe.CertInfo) bool {
	leaf := tlsLeafCert(chain)
	return leaf != nil && (leaf.IsPQ || isPQSignatureAlgorithm(leaf.SignatureAlgorithm))
}

// GradeTLS grades a TLS outcome by the DESIGN.md section 5 TLS tree and
// returns the grade plus the four per-role verdicts (key-exchange,
// server-authentication, client-authentication, signing, in that order).
func GradeTLS(o probe.TLSOutcome) (probe.Grade, []probe.RoleVerdict) {
	p1 := tlsProbeByID(o, "P1")
	p2 := tlsProbeByID(o, "P2")
	p3 := tlsProbeByID(o, "P3")
	p4 := tlsProbeByID(o, "P4")
	p5 := tlsProbeByID(o, "P5")

	if contradictions := tlsContradictions(p1, p2, p3, p4, p5); len(contradictions) > 0 {
		detail := "Grade could not be determined: " + strings.Join(contradictions, "; ") + "."
		return probe.GradeUnknown, buildTLSVerdicts(o, "UNKNOWN", detail)
	}

	p1Hybrid := tlsNegotiatedHybrid(p1)
	p3Hybrid := tlsNegotiatedHybrid(p3)
	authPQ := tlsLeafIsPQ(o.CertChain)

	// 1. P1 did not negotiate hybrid AND P2 negotiated classical.
	if !p1Hybrid && tlsNegotiatedClassical(p2) {
		detail := fmt.Sprintf("P1 (hybrid-only) did not negotiate hybrid while P2 negotiated %s, so the server offers no post-quantum key exchange.", groupName(tlsNegotiatedGroup(p2)))
		return probe.GradeClassicalOnly, buildTLSVerdicts(o, "CLASSICAL", detail)
	}
	// 2. P3 negotiated a classical group while hybrid was offered first.
	if tlsNegotiatedClassical(p3) {
		detail := fmt.Sprintf("P3 offered X25519MLKEM768 first but the server picked %s, so it steers clients to classical key exchange.", groupName(tlsNegotiatedGroup(p3)))
		return probe.GradeSilentDowngrade, buildTLSVerdicts(o, "PREFERS-CLASSICAL", detail)
	}
	// 3. P1 negotiated hybrid and P3 picked hybrid.
	if p1Hybrid && p3Hybrid {
		if authPQ && tlsFailed(p2) && tlsFailed(p4) {
			return probe.GradeFullPQ, buildTLSVerdicts(o, "PQ",
				"P1 negotiated X25519MLKEM768, P3 picked X25519MLKEM768, the leaf certificate is post-quantum signed, and both classical paths (P2 and P4) failed.")
		}
		if authPQ && (tlsSucceeded(p2) || tlsSucceeded(p4)) {
			return probe.GradeClassicalFallback, buildTLSVerdicts(o, "PQ",
				"P1 negotiated X25519MLKEM768 and the leaf certificate is post-quantum signed, but a classical path still succeeds (P2 or P4).")
		}
		// Not authPQ.
		return probe.GradeHybridKEXOnly, buildTLSVerdicts(o, "PQ",
			"P1 negotiated X25519MLKEM768 and P3 picked X25519MLKEM768, but the leaf certificate is not post-quantum signed.")
	}

	// No tree branch matched: the evidence is insufficient, not
	// contradictory, so the grade is UNKNOWN with the gap named.
	detail := fmt.Sprintf("Grade could not be determined: P1 %s, P2 %s, P3 %s, P4 %s.",
		describeTLSProbe(p1), describeTLSProbe(p2), describeTLSProbe(p3), describeTLSProbe(p4))
	return probe.GradeUnknown, buildTLSVerdicts(o, "UNKNOWN", detail)
}

// buildTLSVerdicts assembles the four TLS role verdicts for a grade. The
// key-exchange verdict and detail come from the tree branch; the other
// roles are derived from the evidence (leaf certificate, P5 client-auth).
func buildTLSVerdicts(o probe.TLSOutcome, kexVerdict, kexDetail string) []probe.RoleVerdict {
	p1 := tlsProbeByID(o, "P1")
	p2 := tlsProbeByID(o, "P2")
	p3 := tlsProbeByID(o, "P3")
	p5 := tlsProbeByID(o, "P5")
	kexEvidence := []string{
		"P1: " + describeTLSProbe(p1),
		"P2: " + describeTLSProbe(p2),
		"P3: " + describeTLSProbe(p3),
	}

	leaf := tlsLeafCert(o.CertChain)
	var authVerdict, authDetail string
	var authEvidence []string
	switch {
	case leaf == nil:
		authVerdict = "UNKNOWN"
		authDetail = "No leaf certificate was presented, so the server authentication algorithm could not be determined."
		authEvidence = []string{"P5: " + describeTLSProbe(p5)}
	case tlsLeafIsPQ(o.CertChain):
		authVerdict = "PQ"
		authDetail = fmt.Sprintf("Leaf certificate is signed with %s.", leaf.SignatureAlgorithm)
		authEvidence = []string{fmt.Sprintf("P5: leaf signature algorithm %s", leaf.SignatureAlgorithm)}
	default:
		authVerdict = "CLASSICAL"
		authDetail = fmt.Sprintf("Leaf certificate is signed with %s.", leaf.SignatureAlgorithm)
		authEvidence = []string{fmt.Sprintf("P5: leaf signature algorithm %s", leaf.SignatureAlgorithm)}
	}

	var clientAuthVerdict, clientAuthDetail string
	switch o.ClientAuth {
	case "REQUIRED":
		clientAuthVerdict = "REQUIRED"
		clientAuthDetail = "The server requested a client certificate during the P5 handshake."
	case "NOT-REQUESTED":
		clientAuthVerdict = "NOT-REQUESTED"
		clientAuthDetail = "The P5 handshake completed without the server requesting a client certificate."
	default:
		clientAuthVerdict = "UNKNOWN"
		clientAuthDetail = "Client authentication could not be determined from the P5 handshake."
	}
	clientAuthEvidence := []string{"P5: client-auth " + strings.ToLower(clientAuthVerdict)}

	var signingDetail string
	switch {
	case leaf == nil:
		signingDetail = "No certificate chain was presented, so the signing algorithm could not be determined."
	default:
		signingDetail = fmt.Sprintf("Certificate chain has %d certificate(s) and the leaf is signed with %s.", len(o.CertChain), leaf.SignatureAlgorithm)
	}

	return []probe.RoleVerdict{
		{Role: probe.RoleKEX, Verdict: kexVerdict, Detail: kexDetail, Evidence: kexEvidence},
		{Role: probe.RoleServerAuth, Verdict: authVerdict, Detail: authDetail, Evidence: authEvidence},
		{Role: probe.RoleClientAuth, Verdict: clientAuthVerdict, Detail: clientAuthDetail, Evidence: clientAuthEvidence},
		{Role: probe.RoleSigning, Verdict: authVerdict, Detail: signingDetail, Evidence: authEvidence},
	}
}

// ---------------------------------------------------------------------------
// SSH grading (DESIGN.md section 5, SSH tree)
// ---------------------------------------------------------------------------

const (
	sshMLKEMKEX  = "mlkem768x25519-sha256"
	sshPQHostKey = "ssh-mldsa44-ed25519"
)

// sshFullPQMarker is the honesty marker DESIGN.md section 5 requires in
// the SSH role verdict detail for an advertisement-level FULL-PQ grade:
// the PQ host-key handshake was not completed in v1.
const sshFullPQMarker = "ssh_full_pq_handshake_completed: false"

func sshProbeByID(o probe.SSHOutcome, id string) *probe.SSHProbe {
	for i := range o.Probes {
		if o.Probes[i].ID == id {
			return &o.Probes[i]
		}
	}
	return nil
}

// sshSucceeded reports whether an SSH dial probe completed a negotiation.
// A probe that never ran counts as not succeeded.
func sshSucceeded(p *probe.SSHProbe) bool {
	return p != nil && p.Outcome == "negotiated"
}

// sshHostKeyEvidence returns the effective negotiated host-key algorithm
// and whether it comes from a completed handshake. The S3 probe wins
// (it is the host-key probe and the only one that offers
// ssh-mldsa44-ed25519 first), then S2, then S4. A value carried by a
// probe whose outcome is not "negotiated" was derived by the prober from
// the S1 advertisement intersected with the client offer (RFC 4253
// section 7.1) because x/crypto/ssh cannot complete a handshake with
// ssh-mldsa44-ed25519 in v1; completed=false marks that
// advertisement-level evidence.
func sshHostKeyEvidence(o probe.SSHOutcome) (algo string, completed bool) {
	for _, id := range []string{"S3", "S2", "S4"} {
		if p := sshProbeByID(o, id); p != nil && p.NegotiatedHostKeyAlgo != "" {
			return p.NegotiatedHostKeyAlgo, p.Outcome == "negotiated"
		}
	}
	return "", false
}

// sshS3Downgrade reports whether S3(b) negotiated a classical host key
// while ssh-mldsa44-ed25519 was offered first. Only a completed S3
// negotiation counts: a derived value is advertisement-level evidence,
// not a completed downgrade.
func sshS3Downgrade(s3 *probe.SSHProbe) bool {
	if s3 == nil || s3.Outcome != "negotiated" {
		return false
	}
	if s3.NegotiatedHostKeyAlgo == "" || s3.NegotiatedHostKeyAlgo == sshPQHostKey {
		return false
	}
	return len(s3.ClientOfferedHostKeys) > 0 && s3.ClientOfferedHostKeys[0] == sshPQHostKey
}

// describeSSHProbe renders one SSH probe as a short evidence fragment.
func describeSSHProbe(p *probe.SSHProbe) string {
	if p == nil {
		return "not run"
	}
	switch p.Outcome {
	case "advertised":
		return fmt.Sprintf("advertised KEX %s", strings.Join(p.ServerKEX, ", "))
	case "negotiated":
		parts := []string{}
		if p.NegotiatedKEX != "" {
			parts = append(parts, "KEX "+p.NegotiatedKEX)
		}
		if p.NegotiatedHostKeyAlgo != "" {
			parts = append(parts, "host key "+p.NegotiatedHostKeyAlgo)
		}
		if len(parts) == 0 {
			return "negotiated"
		}
		return "negotiated " + strings.Join(parts, ", ")
	case "failed":
		if p.Error != "" {
			return "failed: " + p.Error
		}
		return "failed"
	case "timeout":
		return "timeout"
	case "transport-error":
		if p.Error != "" {
			return "transport-error: " + p.Error
		}
		return "transport-error"
	default:
		if p.Error != "" {
			return p.Outcome + ": " + p.Error
		}
		return p.Outcome
	}
}

// sshContradictions returns every contradiction in the SSH evidence.
// Contradictions outrank the tree.
func sshContradictions(o probe.SSHOutcome, s1, s2, s3, s4 *probe.SSHProbe) []string {
	var out []string
	s1Usable := s1 != nil && (s1.Outcome == "advertised" || len(s1.ServerKEX) > 0)
	if !s1Usable {
		out = append(out, "S1 did not produce a server KEX list")
	}
	allFailed := true
	for _, p := range []*probe.SSHProbe{s1, s2, s3, s4} {
		if p != nil && (p.Outcome == "advertised" || p.Outcome == "negotiated") {
			allFailed = false
		}
	}
	if allFailed {
		out = append(out, "every probe errored")
	}
	if s1Usable {
		hasMLKEM := containsString(s1.ServerKEX, sshMLKEMKEX)
		for _, p := range []*probe.SSHProbe{s2, s3, s4} {
			if p != nil && p.NegotiatedKEX == sshMLKEMKEX && !hasMLKEM {
				out = append(out, fmt.Sprintf("%s negotiated %s but S1 does not advertise it", p.ID, sshMLKEMKEX))
			}
		}
		hostKey, _ := sshHostKeyEvidence(o)
		if hostKey == sshPQHostKey && len(s1.ServerHostKeyAlgos) > 0 &&
			!containsString(s1.ServerHostKeyAlgos, sshPQHostKey) {
			out = append(out, "negotiated host key is ssh-mldsa44-ed25519 but S1 does not advertise it")
		}
	}
	return out
}

// GradeSSH grades an SSH outcome by the DESIGN.md section 5 SSH tree and
// returns the grade plus the four per-role verdicts (key-exchange,
// server-authentication, client-authentication, signing, in that order).
// The SSH FULL-PQ grade is advertisement-level in v1 (see DESIGN.md
// section 5 note): it rests on the S1 advertisement plus a successful
// ML-KEM KEX (S2) or a host-key value derived from that advertisement,
// not on a completed PQ host-key handshake, and the verdict detail says
// so via ssh_full_pq_handshake_completed: false.
func GradeSSH(o probe.SSHOutcome) (probe.Grade, []probe.RoleVerdict) {
	s1 := sshProbeByID(o, "S1")
	s2 := sshProbeByID(o, "S2")
	s3 := sshProbeByID(o, "S3")
	s4 := sshProbeByID(o, "S4")

	if contradictions := sshContradictions(o, s1, s2, s3, s4); len(contradictions) > 0 {
		detail := "Grade could not be determined: " + strings.Join(contradictions, "; ") + "."
		return probe.GradeUnknown, buildSSHVerdicts(o, "UNKNOWN", detail, false)
	}

	// 1. S1 KEX list contains no mlkem768x25519-sha256.
	if !containsString(s1.ServerKEX, sshMLKEMKEX) {
		return probe.GradeClassicalOnly, buildSSHVerdicts(o, "CLASSICAL",
			"Server KEX list contains no mlkem768x25519-sha256, so only classical key exchange is available.", false)
	}

	hostKey, hostKeyCompleted := sshHostKeyEvidence(o)
	// Advertisement-level PQ host key: the effective host key is
	// ssh-mldsa44-ed25519 but no handshake completed with it (the v1
	// ssh client cannot complete that handshake).
	advOnly := hostKey == sshPQHostKey && !hostKeyCompleted
	pqHostKey := hostKey == sshPQHostKey

	// 2/3. PQ host key: FULL-PQ when the classical-only KEX failed,
	// CLASSICAL-FALLBACK when it still succeeded.
	if pqHostKey {
		if !sshSucceeded(s4) {
			if advOnly {
				return probe.GradeFullPQ, buildSSHVerdicts(o, "PQ",
					"ML-KEM key exchange is advertised (S1) and the server advertises ssh-mldsa44-ed25519, with "+sshFullPQMarker+" because x/crypto/ssh cannot complete a handshake with that host-key algorithm.", true)
			}
			return probe.GradeFullPQ, buildSSHVerdicts(o, "PQ",
				"ML-KEM key exchange completed (S2) and the negotiated host key is ssh-mldsa44-ed25519, and the classical-only KEX (S4) failed.", false)
		}
		return probe.GradeClassicalFallback, buildSSHVerdicts(o, "PQ",
			"Host key is post-quantum but the classical-only KEX (S4) still succeeds.", advOnly)
	}

	// 4. Host key is classical: SILENT-DOWNGRADE when S3(b) negotiated a
	// classical host key while ssh-mldsa44-ed25519 was offered first,
	// otherwise HYBRID-KEX-ONLY (S3(b) not run or inconclusive).
	if sshS3Downgrade(s3) {
		return probe.GradeSilentDowngrade, buildSSHVerdicts(o, "PQ",
			"ML-KEM key exchange is available but S3 negotiated a classical host key while ssh-mldsa44-ed25519 was offered first.", false)
	}
	return probe.GradeHybridKEXOnly, buildSSHVerdicts(o, "PQ",
		"ML-KEM key exchange is available but the host key is classical or was not determined to be post-quantum.", false)
}

// buildSSHVerdicts assembles the four SSH role verdicts for a grade. The
// key-exchange verdict and detail come from the tree branch; the other
// roles are derived from the evidence. SSH client-authentication is
// always NOT-PROBED in v1 (DESIGN.md section 5).
func buildSSHVerdicts(o probe.SSHOutcome, kexVerdict, kexDetail string, advOnly bool) []probe.RoleVerdict {
	s1 := sshProbeByID(o, "S1")
	s2 := sshProbeByID(o, "S2")
	s3 := sshProbeByID(o, "S3")
	s4 := sshProbeByID(o, "S4")
	kexEvidence := []string{
		"S1: " + describeSSHProbe(s1),
		"S2: " + describeSSHProbe(s2),
		"S3: " + describeSSHProbe(s3),
		"S4: " + describeSSHProbe(s4),
	}

	hostKey, hostKeyCompleted := sshHostKeyEvidence(o)
	pqAdvertised := s1 != nil && containsString(s1.ServerHostKeyAlgos, sshPQHostKey)

	// server-authentication: PQ / CLASSICAL / UNKNOWN.
	var authVerdict, authDetail string
	switch {
	case hostKey == sshPQHostKey && hostKeyCompleted:
		authVerdict = "PQ"
		authDetail = "Negotiated host key is ssh-mldsa44-ed25519."
	case hostKey == sshPQHostKey && !hostKeyCompleted:
		authVerdict = "PQ"
		authDetail = "Server advertises ssh-mldsa44-ed25519 and the host-key algorithm was derived from that advertisement, but the post-quantum host-key handshake was not completed (" + sshFullPQMarker + ")."
	case hostKey != "" && hostKeyCompleted:
		authVerdict = "CLASSICAL"
		authDetail = fmt.Sprintf("Negotiated host key is %s.", hostKey)
	case hostKey != "":
		authVerdict = "CLASSICAL"
		authDetail = fmt.Sprintf("Host-key algorithm derived from the S1 advertisement is %s.", hostKey)
	case s1 != nil && len(s1.ServerHostKeyAlgos) > 0 && !pqAdvertised:
		authVerdict = "CLASSICAL"
		authDetail = fmt.Sprintf("Server advertises only classical host-key algorithms (%s).", strings.Join(s1.ServerHostKeyAlgos, ", "))
	case pqAdvertised:
		authVerdict = "UNKNOWN"
		authDetail = "Server advertises ssh-mldsa44-ed25519 but no post-quantum host key was negotiated."
	default:
		authVerdict = "UNKNOWN"
		authDetail = "No host-key algorithm was negotiated or advertised."
	}

	// signing: PQ / CLASSICAL / ADVERTISED-ONLY / NOT-PROBED.
	var signingVerdict, signingDetail string
	switch {
	case hostKey == sshPQHostKey && hostKeyCompleted:
		signingVerdict = "PQ"
		signingDetail = "Negotiated host key is ssh-mldsa44-ed25519."
	case hostKey == sshPQHostKey && !hostKeyCompleted:
		signingVerdict = "ADVERTISED-ONLY"
		signingDetail = "Server lists ssh-mldsa44-ed25519 but the handshake could not be completed in v1 (" + sshFullPQMarker + ")."
	case hostKey != "":
		signingVerdict = "CLASSICAL"
		signingDetail = fmt.Sprintf("Negotiated host key is %s.", hostKey)
	case pqAdvertised:
		signingVerdict = "ADVERTISED-ONLY"
		signingDetail = "Server lists ssh-mldsa44-ed25519 but no handshake with that host key was completed."
	case s1 != nil && len(s1.ServerHostKeyAlgos) > 0:
		signingVerdict = "CLASSICAL"
		signingDetail = fmt.Sprintf("Server host-key algorithms are classical (%s).", strings.Join(s1.ServerHostKeyAlgos, ", "))
	default:
		signingVerdict = "NOT-PROBED"
		signingDetail = "No host-key algorithm evidence was recorded."
	}

	hostKeyEvidence := []string{}
	if hostKey != "" {
		hostKeyEvidence = append(hostKeyEvidence, "negotiated host key "+hostKey)
	}
	if s1 != nil && len(s1.ServerHostKeyAlgos) > 0 {
		hostKeyEvidence = append(hostKeyEvidence, "S1: server host-key algorithms "+strings.Join(s1.ServerHostKeyAlgos, ", "))
	}
	if len(hostKeyEvidence) == 0 {
		hostKeyEvidence = []string{"S1: " + describeSSHProbe(s1)}
	}

	return []probe.RoleVerdict{
		{Role: probe.RoleKEX, Verdict: kexVerdict, Detail: kexDetail, Evidence: kexEvidence},
		{Role: probe.RoleServerAuth, Verdict: authVerdict, Detail: authDetail, Evidence: hostKeyEvidence},
		{Role: probe.RoleClientAuth, Verdict: "NOT-PROBED", Detail: "v1 does not attempt SSH user authentication; the role is reported as NOT-PROBED, not as a pass", Evidence: []string{"S1-S4: no user authentication attempted"}},
		{Role: probe.RoleSigning, Verdict: signingVerdict, Detail: signingDetail, Evidence: hostKeyEvidence},
	}
}
