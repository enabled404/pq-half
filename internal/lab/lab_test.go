package lab

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/enabled404/pq-half/internal/bundle"
	"github.com/enabled404/pq-half/internal/grade"
	"github.com/enabled404/pq-half/internal/probe"
	"github.com/enabled404/pq-half/internal/tlsprobe"
	"golang.org/x/crypto/ssh"
)

// --- certificate generation ---

func TestGenerateRSACert(t *testing.T) {
	cert, err := GenerateRSACert()
	if err != nil {
		t.Fatalf("GenerateRSACert: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("no certificate DER in tls.Certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse RSA leaf: %v", err)
	}
	if leaf.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("PublicKeyAlgorithm = %v, want RSA", leaf.PublicKeyAlgorithm)
	}
	if leaf.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("SignatureAlgorithm = %v, want SHA256-RSA", leaf.SignatureAlgorithm)
	}
}

func TestGenerateMLDSACert(t *testing.T) {
	cert, err := GenerateMLDSACert()
	if err != nil {
		t.Fatalf("GenerateMLDSACert: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("no certificate DER in tls.Certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse ML-DSA leaf: %v", err)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA44 {
		t.Fatalf("SignatureAlgorithm = %v (%s), want ML-DSA-44", leaf.SignatureAlgorithm, leaf.SignatureAlgorithm)
	}
	if leaf.SignatureAlgorithm.String() != "ML-DSA-44" {
		t.Errorf("SignatureAlgorithm.String() = %q, want %q", leaf.SignatureAlgorithm.String(), "ML-DSA-44")
	}
	if leaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Errorf("PublicKeyAlgorithm = %v, want ML-DSA", leaf.PublicKeyAlgorithm)
	}
	// The cert must be usable by a real stdlib server: the leaf's
	// signature must verify against its own public key.
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Errorf("self-signed ML-DSA-44 signature does not verify: %v", err)
	}
}

// --- TLS lab servers: plain crypto/tls handshakes ---

func tlsDial(t *testing.T, addr string, curves []tls.CurveID, minVersion, maxVersion uint16) *tls.ConnectionState {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "localhost",
		CurvePreferences:   curves,
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("TLS dial to %s (curves %v, min %x, max %x): %v", addr, curves, minVersion, maxVersion, err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return &cs
}

func TestTLSServerNegotiatedGroups(t *testing.T) {
	rsaCert, err := GenerateRSACert()
	if err != nil {
		t.Fatalf("GenerateRSACert: %v", err)
	}
	mldsaCert, err := GenerateMLDSACert()
	if err != nil {
		t.Fatalf("GenerateMLDSACert: %v", err)
	}
	both := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	cases := []struct {
		name        string
		cert        tls.Certificate
		start       func(cert tls.Certificate) (*TLSServer, error)
		wantCurve   tls.CurveID
		wantVersion uint16
		wantSigAlg  x509.SignatureAlgorithm
		// hybridOnlyCurve, when set, is the group expected when the
		// client offers only X25519MLKEM768.
		hybridOnlyCurve tls.CurveID
	}{
		{"classical", rsaCert, func(c tls.Certificate) (*TLSServer, error) {
			return StartTLSServer(c, []tls.CurveID{tls.X25519}, tls.VersionTLS12)
		}, tls.X25519, tls.VersionTLS13, x509.SHA256WithRSA, 0},
		{"hybrid-kex", rsaCert, func(c tls.Certificate) (*TLSServer, error) {
			return StartTLSServer(c, both, tls.VersionTLS12)
		}, tls.X25519MLKEM768, tls.VersionTLS13, x509.SHA256WithRSA, 0},
		{"silent-downgrade", rsaCert, func(c tls.Certificate) (*TLSServer, error) {
			return StartPreferClassicalTLSServer(c, tls.VersionTLS12)
		}, tls.X25519, tls.VersionTLS13, x509.SHA256WithRSA, tls.X25519MLKEM768},
		{"classical-fallback", mldsaCert, func(c tls.Certificate) (*TLSServer, error) {
			return StartTLSServer(c, both, tls.VersionTLS12)
		}, tls.X25519MLKEM768, tls.VersionTLS13, x509.MLDSA44, 0},
		{"full-pq", mldsaCert, func(c tls.Certificate) (*TLSServer, error) {
			return StartTLSServer(c, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
		}, tls.X25519MLKEM768, tls.VersionTLS13, x509.MLDSA44, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := tc.start(tc.cert)
			if err != nil {
				t.Fatalf("start server: %v", err)
			}
			defer srv.Close()
			if srv.Port == 0 || !strings.HasPrefix(srv.Addr, "127.0.0.1:") {
				t.Fatalf("server addr = %q, want 127.0.0.1 with an ephemeral port", srv.Addr)
			}
			cs := tlsDial(t, srv.Addr, both, tls.VersionTLS12, tls.VersionTLS13)
			if cs.CurveID != tc.wantCurve {
				t.Errorf("negotiated CurveID = %v, want %v", cs.CurveID, tc.wantCurve)
			}
			if cs.Version != tc.wantVersion {
				t.Errorf("negotiated Version = %x, want %x", cs.Version, tc.wantVersion)
			}
			if len(cs.PeerCertificates) == 0 {
				t.Fatal("no peer certificates")
			}
			if got := cs.PeerCertificates[0].SignatureAlgorithm; got != tc.wantSigAlg {
				t.Errorf("leaf SignatureAlgorithm = %v, want %v", got, tc.wantSigAlg)
			}
			if tc.hybridOnlyCurve != 0 {
				// The downgrade server still negotiates hybrid when
				// the client offers nothing else (P1 must succeed).
				cs := tlsDial(t, srv.Addr, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
				if cs.CurveID != tc.hybridOnlyCurve {
					t.Errorf("hybrid-only offer negotiated CurveID = %v, want %v", cs.CurveID, tc.hybridOnlyCurve)
				}
			}
		})
	}
}

func TestTLSServerTLS12Behaviour(t *testing.T) {
	rsaCert, err := GenerateRSACert()
	if err != nil {
		t.Fatalf("GenerateRSACert: %v", err)
	}
	mldsaCert, err := GenerateMLDSACert()
	if err != nil {
		t.Fatalf("GenerateMLDSACert: %v", err)
	}
	dial12 := func(t *testing.T, addr string) error {
		t.Helper()
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
		})
		if err != nil {
			return err
		}
		conn.Close()
		return nil
	}
	// TLS 1.2 allowed: the classical (RSA) server accepts it.
	for _, tc := range []struct {
		name   string
		cert   tls.Certificate
		curves []tls.CurveID
		min    uint16
	}{
		{"classical", rsaCert, []tls.CurveID{tls.X25519}, tls.VersionTLS12},
	} {
		t.Run(tc.name+" accepts TLS 1.2", func(t *testing.T) {
			srv, err := StartTLSServer(tc.cert, tc.curves, tc.min)
			if err != nil {
				t.Fatalf("StartTLSServer: %v", err)
			}
			defer srv.Close()
			if err := dial12(t, srv.Addr); err != nil {
				t.Errorf("TLS 1.2 dial failed, want success: %v", err)
			}
		})
	}
	// Go 1.27.4 stdlib limitation, verified 2026-12-04: a TLS 1.2
	// handshake against a server presenting an ML-DSA-44 certificate
	// fails with a server internal_error alert (alert 80) — the stdlib
	// cannot complete TLS 1.2 with an ML-DSA cert. The
	// classical-fallback grade does not depend on P4 succeeding (P2,
	// the classical-only TLS 1.3 probe, is what proves the fallback),
	// but the lab records the limitation here rather than asserting a
	// TLS 1.2 success that the platform cannot deliver.
	t.Run("classical-fallback TLS 1.2 fails in Go stdlib (ML-DSA limitation)", func(t *testing.T) {
		srv, err := StartTLSServer(mldsaCert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS12)
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		defer srv.Close()
		err = dial12(t, srv.Addr)
		if err == nil {
			t.Error("TLS 1.2 dial to ML-DSA server succeeded, want the documented stdlib failure")
		} else if !strings.Contains(err.Error(), "internal error") {
			t.Errorf("TLS 1.2 dial error = %v, want a server internal_error alert", err)
		}
	})
	// TLS 1.2 forbidden: the full-PQ server (MinVersion TLS 1.3) refuses it.
	t.Run("full-pq refuses TLS 1.2", func(t *testing.T) {
		srv, err := StartTLSServer(mldsaCert, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		defer srv.Close()
		if err := dial12(t, srv.Addr); err == nil {
			t.Error("TLS 1.2 dial succeeded, want failure (MinVersion TLS 1.3)")
		}
	})
	// Classical-only offer against the full-PQ server fails: no hybrid group.
	t.Run("full-pq refuses classical-only offer", func(t *testing.T) {
		srv, err := StartTLSServer(mldsaCert, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		defer srv.Close()
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		_, err = tls.DialWithDialer(dialer, "tcp", srv.Addr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			CurvePreferences:   []tls.CurveID{tls.X25519},
			MinVersion:         tls.VersionTLS13,
		})
		if err == nil {
			t.Error("classical-only dial succeeded, want failure (server offers hybrid only)")
		}
	})
}

// --- SSH lab servers ---

// readKEXINIT dials addr, reads the server version string and one KEXINIT
// packet, and returns the advertised KEX and server host-key algorithm lists.
func readKEXINIT(t *testing.T, addr string) (kex, hostKeys []string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	version, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read version string: %v", err)
	}
	if !strings.HasPrefix(version, "SSH-2.0-") {
		t.Fatalf("version string = %q, want SSH-2.0- prefix", version)
	}
	// The server may wait for our version string before sending its
	// KEXINIT (x/crypto/ssh does), so send one before reading the
	// packet — a version string is not a KEXINIT.
	if _, err := conn.Write([]byte("SSH-2.0-pq-half-lab-test\r\n")); err != nil {
		t.Fatalf("write client version string: %v", err)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		t.Fatalf("read packet length: %v", err)
	}
	packetLen := binary.BigEndian.Uint32(lenBuf[:])
	packet := make([]byte, packetLen)
	if _, err := io.ReadFull(br, packet); err != nil {
		t.Fatalf("read packet (%d bytes): %v", packetLen, err)
	}
	if len(packet) < 1 || packet[1] != 20 {
		t.Fatalf("first packet payload type = %d, want 20 (KEXINIT)", packet[1])
	}
	payload := packet[1 : packetLen-uint32(packet[0])]
	// payload[0] is the message type, payload[1:17] the cookie.
	rest := payload[17:]
	readList := func() string {
		if len(rest) < 4 {
			t.Fatal("truncated KEXINIT name-list")
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint32(len(rest)) < n {
			t.Fatal("truncated KEXINIT name-list value")
		}
		s := string(rest[:n])
		rest = rest[n:]
		return s
	}
	kexList := readList()
	hostKeyList := readList()
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	return split(kexList), split(hostKeyList)
}

func sshDial(t *testing.T, addr string, kex []string, hostKeys []string) error {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            "lab",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	if len(kex) > 0 {
		cfg.KeyExchanges = kex
	}
	if len(hostKeys) > 0 {
		cfg.HostKeyAlgorithms = hostKeys
	}
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestSSHServerKEXAdvertisement(t *testing.T) {
	for _, tc := range []struct {
		name string
		kex  []string
	}{
		{"classical", []string{"curve25519-sha256"}},
		{"hybrid-kex", []string{"mlkem768x25519-sha256", "curve25519-sha256"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := StartSSHServer(tc.kex)
			if err != nil {
				t.Fatalf("StartSSHServer: %v", err)
			}
			defer srv.Close()
			if !strings.HasPrefix(srv.Addr, "127.0.0.1:") {
				t.Fatalf("server addr = %q, want 127.0.0.1 with an ephemeral port", srv.Addr)
			}
			gotKEX, gotHostKeys := readKEXINIT(t, srv.Addr)
			// x/crypto/ssh appends its own algorithms after the
			// configured KeyExchanges: curve25519-sha256@libssh.org
			// and kex-strict-s-v00@openssh.com (strict KEX). The
			// configured list must come first, verbatim and in
			// order; the extras are the ssh package's, not the
			// lab's, and do not change any grade (neither is mlkem).
			wantExtra := []string{"curve25519-sha256@libssh.org", "kex-strict-s-v00@openssh.com"}
			if len(gotKEX) != len(tc.kex)+len(wantExtra) {
				t.Fatalf("advertised KEX = %v, want %v plus %v", gotKEX, tc.kex, wantExtra)
			}
			if strings.Join(gotKEX[:len(tc.kex)], ",") != strings.Join(tc.kex, ",") {
				t.Errorf("advertised KEX prefix = %v, want %v", gotKEX[:len(tc.kex)], tc.kex)
			}
			if strings.Join(gotKEX[len(tc.kex):], ",") != strings.Join(wantExtra, ",") {
				t.Errorf("advertised KEX suffix = %v, want %v", gotKEX[len(tc.kex):], wantExtra)
			}
			if strings.Join(gotHostKeys, ",") != "ssh-ed25519" {
				t.Errorf("advertised host keys = %v, want [ssh-ed25519]", gotHostKeys)
			}
		})
	}
}

func TestSSHServerDial(t *testing.T) {
	hybrid, err := StartSSHServer([]string{"mlkem768x25519-sha256", "curve25519-sha256"})
	if err != nil {
		t.Fatalf("StartSSHServer hybrid: %v", err)
	}
	defer hybrid.Close()
	classical, err := StartSSHServer([]string{"curve25519-sha256"})
	if err != nil {
		t.Fatalf("StartSSHServer classical: %v", err)
	}
	defer classical.Close()

	if err := sshDial(t, hybrid.Addr, []string{"mlkem768x25519-sha256"}, nil); err != nil {
		t.Errorf("mlkem-only dial to hybrid server failed: %v", err)
	}
	if err := sshDial(t, hybrid.Addr, []string{"curve25519-sha256"}, nil); err != nil {
		t.Errorf("classical-only dial to hybrid server failed: %v", err)
	}
	if err := sshDial(t, classical.Addr, []string{"mlkem768x25519-sha256"}, nil); err == nil {
		t.Error("mlkem-only dial to classical server succeeded, want failure")
	}
	if err := sshDial(t, classical.Addr, []string{"curve25519-sha256"}, nil); err != nil {
		t.Errorf("classical-only dial to classical server failed: %v", err)
	}
}

func TestRawKEXINITServer(t *testing.T) {
	srv, err := StartRawKEXINITServer(
		[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
		[]string{"ssh-mldsa44-ed25519", "ssh-ed25519"},
	)
	if err != nil {
		t.Fatalf("StartRawKEXINITServer: %v", err)
	}
	defer srv.Close()
	kex, hostKeys := readKEXINIT(t, srv.Addr)
	wantKEX := "mlkem768x25519-sha256,curve25519-sha256"
	if strings.Join(kex, ",") != wantKEX {
		t.Errorf("advertised KEX = %v, want %s", kex, wantKEX)
	}
	wantHostKeys := "ssh-mldsa44-ed25519,ssh-ed25519"
	if strings.Join(hostKeys, ",") != wantHostKeys {
		t.Errorf("advertised host keys = %v, want %s", hostKeys, wantHostKeys)
	}
	// A real SSH dial must not complete against the KEXINIT-only server.
	if err := sshDial(t, srv.Addr, []string{"mlkem768x25519-sha256"}, nil); err == nil {
		t.Error("SSH dial to KEXINIT-only server succeeded, want failure (handshake never completes)")
	}
}

// --- lab Run: grades, per-role verdicts, filter ---

func TestLabRunAll(t *testing.T) {
	rep, err := Run("")
	if err != nil {
		t.Fatalf("Run(\"\"): %v", err)
	}
	if len(rep.Cases) != 9 {
		t.Fatalf("Run(\"\") returned %d cases, want 9", len(rep.Cases))
	}
	for _, c := range rep.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if !c.Pass {
				t.Errorf("FAIL: expected %s, got %s; detail: %s", c.Expected, c.Got, c.Detail)
			}
		})
	}
}

// runCase runs the lab with a filter and returns the CaseResult whose
// Name is exactly name. Filters are substring matches (Run's contract),
// so e.g. "lab-classical" also selects "lab-classical-fallback".
func runCase(t *testing.T, name string) CaseResult {
	t.Helper()
	rep, err := Run(name)
	if err != nil {
		t.Fatalf("Run(%q): %v", name, err)
	}
	for _, c := range rep.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("Run(%q) returned no case named %q (got %d cases)", name, name, len(rep.Cases))
	return CaseResult{}
}

// TestLabGrades asserts, for every grade in DESIGN.md section 5, that at
// least one lab case produces that grade with the correct per-role
// verdicts. The verdict assertions live in the case table in lab.go;
// here each grade is reached through its flagship case.
func TestLabGrades(t *testing.T) {
	grades := []struct {
		grade probe.Grade
		name  string // exact case name
	}{
		{probe.GradeFullPQ, "lab-full-pq"},
		{probe.GradeHybridKEXOnly, "lab-hybrid-kex"},
		{probe.GradeClassicalFallback, "lab-classical-fallback"},
		{probe.GradeSilentDowngrade, "lab-silent-downgrade"},
		{probe.GradeClassicalOnly, "lab-classical"},
		{probe.GradeFullPQ, "lab-ssh-full-pq"},
		{probe.GradeHybridKEXOnly, "lab-ssh-hybrid-kex"},
		{probe.GradeSilentDowngrade, "lab-ssh-hybrid-kex-s3b"},
		{probe.GradeClassicalOnly, "lab-ssh-classical"},
	}
	for _, g := range grades {
		t.Run(g.name, func(t *testing.T) {
			c := runCase(t, g.name)
			if c.Got != g.grade {
				t.Errorf("grade = %s, want %s; detail: %s", c.Got, g.grade, c.Detail)
			}
			if !c.Pass {
				t.Errorf("case did not pass (verdict mismatch?): detail: %s", c.Detail)
			}
		})
	}
}

func TestLabFilter(t *testing.T) {
	rep, err := Run("full-pq")
	if err != nil {
		t.Fatalf("Run(\"full-pq\"): %v", err)
	}
	if len(rep.Cases) != 2 {
		t.Fatalf("Run(\"full-pq\") returned %d cases, want 2 (lab-full-pq, lab-ssh-full-pq)", len(rep.Cases))
	}
	for _, c := range rep.Cases {
		if !strings.Contains(c.Name, "full-pq") {
			t.Errorf("case %q does not contain filter %q", c.Name, "full-pq")
		}
	}
	if _, err := Run("no-such-case"); err == nil {
		t.Error("Run(\"no-such-case\") returned no error, want an error for a filter matching nothing")
	}
}

// TestLabRepeatableGrade runs the same case twice and requires the same
// grade both times.
func TestLabRepeatableGrade(t *testing.T) {
	var grades []probe.Grade
	for i := 0; i < 2; i++ {
		rep, err := Run("lab-full-pq")
		if err != nil {
			t.Fatalf("Run(\"lab-full-pq\") attempt %d: %v", i+1, err)
		}
		grades = append(grades, rep.Cases[0].Got)
	}
	if grades[0] != grades[1] {
		t.Errorf("grades differ across runs: %v vs %v", grades[0], grades[1])
	}
}

// TestLabDeterminism scans the same lab server twice and requires the
// same grade and the same bundle fingerprint once started_at is
// excluded (the fingerprint spec excludes started_at; see DESIGN.md
// section 6).
//
// Two things are normalised before fingerprinting, and the normalisation
// is the point of the test, not a fudge:
//
//   - DurationMs is wall-clock timing, not evidence: two live scans
//     never take exactly the same number of milliseconds.
//   - ClientHelloSHA256, ServerHelloSHA256 and ServerHelloRawBase64
//     carry per-run randomness by design: every ClientHello has a fresh
//     32-byte random and fresh ephemeral key shares, and every
//     ServerHello has a fresh server random (DESIGN.md section 3). Two
//     scans of the same server therefore never produce byte-identical
//     transcripts, so the fingerprint cannot be byte-identical either
//     unless those fields are excluded.
//
// The fingerprint spec (DESIGN.md section 6) excludes only fingerprint,
// signature, signer_public_key and started_at, so a literal
// fingerprint-equality claim across two live scans does not hold
// against the real prober: the grade is deterministic, the fingerprint
// is deterministic modulo the per-run random transcript bytes. The
// started_at exclusion itself is tested directly: the two results carry
// different started_at values and must still fingerprint identically
// after normalisation.
func TestLabDeterminism(t *testing.T) {
	cert, err := GenerateMLDSACert()
	if err != nil {
		t.Fatalf("GenerateMLDSACert: %v", err)
	}
	srv, err := StartTLSServer(cert, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
	if err != nil {
		t.Fatalf("StartTLSServer: %v", err)
	}
	defer srv.Close()

	scanOnce := func(startedAt string) *probe.ScanResult {
		t.Helper()
		out, err := tlsprobe.ProbeTLS(context.Background(), "127.0.0.1", srv.Port, probeTimeout)
		if err != nil {
			t.Fatalf("ProbeTLS: %v", err)
		}
		g, verdicts := grade.GradeTLS(out)
		r := &probe.ScanResult{
			Tool:          "pq-half",
			ToolVersion:   "test",
			Target:        "127.0.0.1",
			Host:          "127.0.0.1",
			Port:          srv.Port,
			StartedAt:     startedAt,
			TLSProbes:     out.Probes,
			TLSCertChain:  out.CertChain,
			TLSClientAuth: out.ClientAuth,
			RoleVerdicts:  verdicts,
			TLSGrade:      g,
			OverallGrade:  g,
		}
		normalizeForFingerprint(r)
		return r
	}
	first := scanOnce("2026-12-04T10:00:00Z")
	second := scanOnce("2026-12-04T10:00:01Z")
	if first.TLSGrade != second.TLSGrade {
		t.Fatalf("grades differ: %s vs %s", first.TLSGrade, second.TLSGrade)
	}
	if first.TLSGrade != probe.GradeFullPQ {
		t.Fatalf("grade = %s, want FULL-PQ", first.TLSGrade)
	}
	f1 := bundle.Fingerprint(first)
	f2 := bundle.Fingerprint(second)
	if f1 == "" || f2 == "" {
		t.Fatal("empty fingerprint")
	}
	if f1 != f2 {
		t.Errorf("fingerprints differ across identical scans:\n  %s\n  %s", f1, f2)
	}
}

// normalizeForFingerprint zeroes the per-run fields of a ScanResult
// that cannot be identical across two live scans of the same server:
// wall-clock durations and the hashes/raw bytes of transcripts that
// contain fresh randomness (ClientHello random + ephemeral key shares,
// ServerHello random). See TestLabDeterminism.
func normalizeForFingerprint(r *probe.ScanResult) {
	for i := range r.TLSProbes {
		r.TLSProbes[i].DurationMs = 0
		r.TLSProbes[i].ClientHelloSHA256 = ""
		r.TLSProbes[i].ClientHelloRawBase64 = ""
		r.TLSProbes[i].ServerHelloSHA256 = ""
		r.TLSProbes[i].ServerHelloRawBase64 = ""
	}
	for i := range r.SSHProbes {
		r.SSHProbes[i].DurationMs = 0
		r.SSHProbes[i].KEXInitSHA256 = ""
		r.SSHProbes[i].ServerKEXInitRawBase64 = ""
	}
}
