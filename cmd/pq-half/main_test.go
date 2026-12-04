package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/enabled404/pq-half/internal/lab"
)

func TestRunVersion(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"scan"},
		{"scan", "a", "b"},
		{"verify"},
		{"verify", "a", "b"},
		{"version", "extra"},
	} {
		if code := run(args); code != 1 {
			t.Errorf("run(%v) exit = %d, want 1", args, code)
		}
	}
}

func TestExtractHost(t *testing.T) {
	valueFlags := map[string]bool{
		"port": true, "ssh-port": true, "timeout": true,
		"proof-bundle": true, "signing-key": true,
	}
	cases := []struct {
		args     []string
		wantHost string
		wantRest []string
	}{
		{[]string{"example.com", "--ssh", "--timeout", "10s"},
			"example.com", []string{"--ssh", "--timeout", "10s"}},
		{[]string{"--ssh", "example.com", "--port", "8443"},
			"example.com", []string{"--ssh", "--port", "8443"}},
		{[]string{"--proof-bundle", "/tmp/x", "example.com"},
			"example.com", []string{"--proof-bundle", "/tmp/x"}},
		{[]string{"example.com", "--proof-bundle=/tmp/x", "--json"},
			"example.com", []string{"--proof-bundle=/tmp/x", "--json"}},
		{[]string{"--ssh"}, "", []string{"--ssh"}},
	}
	for _, c := range cases {
		host, rest := extractHost(c.args, valueFlags)
		if host != c.wantHost || !reflect.DeepEqual(rest, c.wantRest) {
			t.Errorf("extractHost(%v) = (%q, %v), want (%q, %v)",
				c.args, host, rest, c.wantHost, c.wantRest)
		}
	}
}

func TestProbeOneLine(t *testing.T) {
	if got := probeOneLine("negotiated", "X25519MLKEM768", ""); got != "negotiated -- X25519MLKEM768" {
		t.Errorf("probeOneLine = %q", got)
	}
	if got := probeOneLine("failed", "", "boom"); got != "failed -- boom" {
		t.Errorf("probeOneLine = %q", got)
	}
}

// startLabTLSServer starts a lab TLS server with the given certificate
// kind and curve list and returns its port. It mirrors the lab cases:
// pqCert with only X25519MLKEM768 and TLS 1.3 minimum is lab-full-pq;
// a classical cert with only X25519 and TLS 1.2 minimum is
// lab-classical.
func startLabTLSServer(t *testing.T, pqCert bool, curves []tls.CurveID, minVersion uint16) int {
	t.Helper()
	var cert tls.Certificate
	var err error
	if pqCert {
		cert, err = lab.GenerateMLDSACert()
	} else {
		cert, err = lab.GenerateRSACert()
	}
	if err != nil {
		t.Fatalf("generate test cert: %v", err)
	}
	srv, err := lab.StartTLSServer(cert, curves, minVersion)
	if err != nil {
		t.Fatalf("start lab TLS server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv.Port
}

func TestRunGateLab(t *testing.T) {
	fullPQPort := startLabTLSServer(t, true, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
	classicalPort := startLabTLSServer(t, false, []tls.CurveID{tls.X25519}, tls.VersionTLS12)

	gateArgs := func(port int, minGrade string) []string {
		return []string{"gate", "127.0.0.1", "--port", fmt.Sprint(port),
			"--min-grade", minGrade, "--timeout", "10s"}
	}
	// Gate passes on lab-full-pq and fails on lab-classical when the
	// minimum is HYBRID-KEX-ONLY.
	if code := run(gateArgs(fullPQPort, "HYBRID-KEX-ONLY")); code != 0 {
		t.Errorf("gate lab-full-pq min HYBRID-KEX-ONLY exit = %d, want 0", code)
	}
	if code := run(gateArgs(classicalPort, "HYBRID-KEX-ONLY")); code != 1 {
		t.Errorf("gate lab-classical min HYBRID-KEX-ONLY exit = %d, want 1", code)
	}
	// Boundary: the minimum is met exactly, and FULL-PQ is above it.
	if code := run(gateArgs(fullPQPort, "FULL-PQ")); code != 0 {
		t.Errorf("gate lab-full-pq min FULL-PQ exit = %d, want 0", code)
	}
	if code := run(gateArgs(classicalPort, "CLASSICAL-ONLY")); code != 0 {
		t.Errorf("gate lab-classical min CLASSICAL-ONLY exit = %d, want 0", code)
	}
	if code := run(gateArgs(classicalPort, "FULL-PQ")); code != 1 {
		t.Errorf("gate lab-classical min FULL-PQ exit = %d, want 1", code)
	}
}

func TestRunGateUsageErrors(t *testing.T) {
	fullPQPort := startLabTLSServer(t, true, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
	for _, args := range [][]string{
		// Missing --min-grade.
		{"gate", "127.0.0.1", "--port", fmt.Sprint(fullPQPort)},
		// Invalid --min-grade values.
		{"gate", "127.0.0.1", "--port", fmt.Sprint(fullPQPort), "--min-grade", "UNKNOWN"},
		{"gate", "127.0.0.1", "--port", fmt.Sprint(fullPQPort), "--min-grade", "PQ"},
		{"gate", "127.0.0.1", "--port", fmt.Sprint(fullPQPort), "--min-grade", ""},
		// No host.
		{"gate", "--min-grade", "HYBRID-KEX-ONLY"},
	} {
		if code := run(args); code != 1 {
			t.Errorf("run(%v) exit = %d, want 1", args, code)
		}
	}
}

// startDeadTLSServer starts a TCP listener that accepts and immediately
// closes every connection: the TLS probes all fail at the transport
// layer, so the scan grades UNKNOWN instead of a real grade.
func startDeadTLSServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRunGateUnknownAndUnreachableFail(t *testing.T) {
	// UNKNOWN: every probe fails against a dead TCP listener, so the
	// grade is UNKNOWN and the gate must fail.
	deadPort := startDeadTLSServer(t)
	if code := run([]string{"gate", "127.0.0.1", "--port", fmt.Sprint(deadPort),
		"--min-grade", "CLASSICAL-ONLY", "--timeout", "2s"}); code != 1 {
		t.Errorf("gate UNKNOWN min CLASSICAL-ONLY exit = %d, want 1", code)
	}
	// UNREACHABLE: nothing listens on this port, so the scan cannot run.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if code := run([]string{"gate", "127.0.0.1", "--port", fmt.Sprint(closedPort),
		"--min-grade", "CLASSICAL-ONLY", "--timeout", "2s"}); code != 1 {
		t.Errorf("gate unreachable min CLASSICAL-ONLY exit = %d, want 1", code)
	}
}

func TestRunLogCLI(t *testing.T) {
	// The checked-in cloudflare bundle is a real, valid bundle.
	bundlePath, err := filepath.Abs(filepath.Join("..", "..", "examples", "proof-bundle-cloudflare"))
	if err != nil {
		t.Fatalf("bundle path: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "log.jsonl")

	if code := run([]string{"log", "append", bundlePath, "--log", logPath}); code != 0 {
		t.Errorf("log append exit = %d, want 0", code)
	}
	if code := run([]string{"log", "append", bundlePath, "--log", logPath}); code != 0 {
		t.Errorf("log append (second entry) exit = %d, want 0", code)
	}
	if code := run([]string{"log", "verify", logPath}); code != 0 {
		t.Errorf("log verify exit = %d, want 0", code)
	}
	// Tamper with one byte in the first entry: verify must fail.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	tampered := []byte(raw)
	for i, b := range tampered {
		if b == 'c' { // inside "cloudflare.com"
			tampered[i] = 'X'
			break
		}
	}
	if err := os.WriteFile(logPath, tampered, 0o644); err != nil {
		t.Fatalf("rewrite log: %v", err)
	}
	if code := run([]string{"log", "verify", logPath}); code == 0 {
		t.Errorf("log verify after tamper exit = %d, want non-zero", code)
	}
}

func TestRunLogCLIUsageErrors(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")
	for _, args := range [][]string{
		{"log"},
		{"log", "bogus"},
		{"log", "append"},
		{"log", "append", "/nonexistent-bundle", "--log", logPath},
		{"log", "verify", "a", "b"},
	} {
		if code := run(args); code != 1 {
			t.Errorf("run(%v) exit = %d, want 1", args, code)
		}
	}
	// Verify on a missing log reports 0 entries, not an error.
	if code := run([]string{"log", "verify", logPath}); code != 0 {
		t.Errorf("log verify missing log exit = %d, want 0", code)
	}
}
