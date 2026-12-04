package bundle

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/enabled404/pq-half/internal/probe"
)

func sampleResult() *probe.ScanResult {
	serverHello := []byte{0x16, 0x03, 0x01, 0x00, 0x2e, 0x02, 0x00, 0x00, 0x2a, 0x03, 0x03}
	return &probe.ScanResult{
		Tool:        "pq-half",
		ToolVersion: "v1.0.0-dev",
		Target:      "example.test",
		Host:        "example.test",
		Port:        443,
		SSHPort:     22,
		StartedAt:   "2026-12-04T10:00:00Z",
		TLSProbes: []probe.TLSProbe{
			{
				ID: "P1", Name: "hybrid-only",
				OfferedGroups:     []uint16{4588},
				OfferedGroupNames: []string{"X25519MLKEM768"},
				MaxVersion:        0x0304,
				NegotiatedGroup:   4588, NegotiatedGroupName: "X25519MLKEM768",
				Outcome:              "negotiated",
				ClientHelloSHA256:    "aabbcc",
				ServerHelloSHA256:    "ddeeff",
				ServerHelloRawBase64: base64.StdEncoding.EncodeToString(serverHello),
				DurationMs:           12,
			},
			{ID: "P2", Name: "classical-only", OfferedGroups: []uint16{29},
				OfferedGroupNames: []string{"X25519"}, MaxVersion: 0x0304,
				Outcome: "failed", Error: "handshake failure", ClientHelloSHA256: "001122", DurationMs: 9},
		},
		TLSCertChain: []probe.CertInfo{
			{Subject: "CN=example.test", Issuer: "CN=Test CA",
				SignatureAlgorithm: "ML-DSA-44", PublicKeyAlgorithm: "ML-DSA-44",
				NotAfter: "2027-12-04T10:00:00Z", IsPQ: true},
		},
		TLSClientAuth: "NOT-REQUESTED",
		SSHProbes: []probe.SSHProbe{
			{ID: "S1", Name: "kexinit-advertisement",
				ServerKEX:          []string{"mlkem768x25519-sha256", "curve25519-sha256"},
				ServerHostKeyAlgos: []string{"ssh-ed25519"},
				ServerCiphers:      []string{"chacha20-poly1305@openssh.com"},
				Outcome:            "advertised", KEXInitSHA256: "112233", DurationMs: 5},
			{ID: "S2", Name: "mlkem-only", ClientOfferedKEX: []string{"mlkem768x25519-sha256"},
				NegotiatedKEX: "mlkem768x25519-sha256", NegotiatedHostKeyAlgo: "ssh-ed25519",
				Outcome: "negotiated", DurationMs: 30},
		},
		RoleVerdicts: []probe.RoleVerdict{
			{Role: probe.RoleKEX, Verdict: "PQ", Detail: "Hybrid KEX negotiated.",
				Evidence: []string{"P1 negotiated X25519MLKEM768"}},
			{Role: probe.RoleServerAuth, Verdict: "PQ", Detail: "Leaf certificate is ML-DSA signed.",
				Evidence: []string{"P5 leaf ML-DSA-44"}},
		},
		TLSGrade:     probe.GradeHybridKEXOnly,
		SSHGrade:     probe.GradeHybridKEXOnly,
		OverallGrade: probe.GradeHybridKEXOnly,
	}
}

func TestBundleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	r := sampleResult()
	if err := Sign(r, keyPath); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if r.Fingerprint == "" || r.Signature == "" || r.SignerPublicKey == "" {
		t.Fatal("Sign did not fill fingerprint/signature/signer_public_key")
	}
	bundleDir := filepath.Join(dir, "bundle")
	if err := Write(bundleDir, r); err != nil {
		t.Fatalf("Write: %v", err)
	}
	for _, name := range []string{"bundle.json", "transcript.txt", "probe-p1-serverhello.bin", "bundle.pcap"} {
		if _, err := os.Stat(filepath.Join(bundleDir, name)); err != nil {
			t.Errorf("missing bundle file %s: %v", name, err)
		}
	}
	// .bin content is the verbatim ServerHello bytes.
	raw, _ := os.ReadFile(filepath.Join(bundleDir, "probe-p1-serverhello.bin"))
	want, _ := base64.StdEncoding.DecodeString(r.TLSProbes[0].ServerHelloRawBase64)
	if !bytes.Equal(raw, want) {
		t.Errorf(".bin content = %x, want %x", raw, want)
	}
	// Transcript carries one section per probe with offered/negotiated
	// values, error strings and blob hashes.
	tr, _ := os.ReadFile(filepath.Join(bundleDir, "transcript.txt"))
	for _, needle := range []string{"[P1] hybrid-only", "X25519MLKEM768", "aabbcc",
		"[P2] classical-only", "handshake failure", "[S1] kexinit-advertisement",
		"mlkem768x25519-sha256", "112233", "HYBRID-KEX-ONLY"} {
		if !strings.Contains(string(tr), needle) {
			t.Errorf("transcript missing %q", needle)
		}
	}
	// Read + Verify from both the directory and the file path.
	for _, path := range []string{bundleDir, filepath.Join(bundleDir, "bundle.json")} {
		got, err := Verify(path)
		if err != nil {
			t.Fatalf("Verify(%s): %v", path, err)
		}
		if got.Fingerprint != r.Fingerprint {
			t.Errorf("Verify fingerprint = %s, want %s", got.Fingerprint, r.Fingerprint)
		}
		if got.OverallGrade != r.OverallGrade {
			t.Errorf("Verify grade = %s, want %s", got.OverallGrade, r.OverallGrade)
		}
	}
}

func TestBundleTamperDetection(t *testing.T) {
	dir := t.TempDir()
	r := sampleResult()
	if err := Sign(r, filepath.Join(dir, "signing.key")); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	bundleDir := filepath.Join(dir, "bundle")
	if err := Write(bundleDir, r); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Flip one byte in bundle.json (inside the grade value).
	p := filepath.Join(bundleDir, "bundle.json")
	raw, _ := os.ReadFile(p)
	raw = bytes.Replace(raw, []byte("HYBRID-KEX-ONLY"), []byte("HYBRID-KEX-ONLX"), 1)
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatalf("tamper write: %v", err)
	}
	if _, err := Verify(bundleDir); err == nil {
		t.Fatal("Verify after tampering: want error, got nil")
	} else {
		t.Logf("Verify after tampering correctly failed: %v", err)
	}
	// Tamper with the signature instead: fingerprint recomputes fine,
	// the signature must fail.
	r2 := sampleResult()
	if err := Sign(r2, filepath.Join(dir, "signing2.key")); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	bundleDir2 := filepath.Join(dir, "bundle2")
	if err := Write(bundleDir2, r2); err != nil {
		t.Fatalf("Write: %v", err)
	}
	p2 := filepath.Join(bundleDir2, "bundle.json")
	raw2, _ := os.ReadFile(p2)
	var decoded map[string]any
	if err := json.Unmarshal(raw2, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sig, _ := base64.StdEncoding.DecodeString(decoded["signature"].(string))
	sig[0] ^= 0xff
	decoded["signature"] = base64.StdEncoding.EncodeToString(sig)
	out, _ := json.Marshal(decoded)
	_ = os.WriteFile(p2, out, 0o644)
	if _, err := Verify(bundleDir2); err == nil {
		t.Fatal("Verify after signature tampering: want error, got nil")
	} else if !strings.Contains(err.Error(), "signature") {
		t.Errorf("signature tamper error = %v, want it to name the signature", err)
	}
}

func TestFingerprintDeterminism(t *testing.T) {
	a := sampleResult()
	b := sampleResult()
	// started_at is excluded from the fingerprint; the fingerprint
	// field itself is excluded too.
	b.StartedAt = "2026-12-05T11:00:00Z"
	b.Fingerprint = "stale"
	if Fingerprint(a) != Fingerprint(b) {
		t.Errorf("fingerprint differs for identical content: %s vs %s", Fingerprint(a), Fingerprint(b))
	}
	if got := Fingerprint(a); len(got) != 64 {
		t.Errorf("fingerprint = %q, want 64 hex chars", got)
	} else if _, err := hex.DecodeString(got); err != nil {
		t.Errorf("fingerprint is not hex: %v", err)
	}
	// Changing real content changes the fingerprint.
	c := sampleResult()
	c.OverallGrade = probe.GradeFullPQ
	if Fingerprint(c) == Fingerprint(a) {
		t.Error("fingerprint unchanged after changing the grade")
	}
	// Signing the same content twice with the same key yields the same
	// fingerprint and a valid signature.
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	x := sampleResult()
	y := sampleResult()
	y.StartedAt = "2026-12-05T11:00:00Z"
	if err := Sign(x, keyPath); err != nil {
		t.Fatalf("Sign x: %v", err)
	}
	if err := Sign(y, keyPath); err != nil {
		t.Fatalf("Sign y: %v", err)
	}
	if x.Fingerprint != y.Fingerprint {
		t.Errorf("signed fingerprints differ: %s vs %s", x.Fingerprint, y.Fingerprint)
	}
	if x.Signature != y.Signature {
		t.Error("Ed25519 signatures differ for the same digest and key")
	}
}

func TestSigningKeyGeneration(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sub", "signing.key")
	k1, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %o, want 0600", fi.Mode().Perm())
	}
	k2, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate again: %v", err)
	}
	if !bytes.Equal([]byte(k1), []byte(k2)) {
		t.Error("reloaded key differs from generated key")
	}
	if _, err := LoadOrCreateSigningKey(""); err != nil {
		// No HOME in some sandboxes; only log.
		t.Logf("default key path: %v", err)
	}
}

func TestPcapFormat(t *testing.T) {
	dir := t.TempDir()
	r := sampleResult()
	if err := Write(filepath.Join(dir, "bundle"), r); err != nil {
		t.Fatalf("Write: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "bundle", "bundle.pcap"))
	if err != nil {
		t.Fatalf("read pcap: %v", err)
	}
	if len(raw) < 24 {
		t.Fatalf("pcap too short: %d bytes", len(raw))
	}
	if !bytes.Equal(raw[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}) {
		t.Errorf("pcap magic = %x, want d4c3b2a1", raw[0:4])
	}
	if binary.LittleEndian.Uint32(raw[20:24]) != 1 {
		t.Errorf("pcap network = %d, want 1 (Ethernet)", binary.LittleEndian.Uint32(raw[20:24]))
	}
	// First packet header + Ethernet + IPv4 + TCP, payload verbatim.
	off := 24
	if len(raw) < off+16 {
		t.Fatalf("pcap has no packet")
	}
	inclLen := binary.LittleEndian.Uint32(raw[off+8 : off+12])
	frame := raw[off+16 : off+16+int(inclLen)]
	if len(frame) < 14+20+20 {
		t.Fatalf("frame too short: %d", len(frame))
	}
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		t.Errorf("ethertype = %x, want 0800", binary.BigEndian.Uint16(frame[12:14]))
	}
	ip := frame[14 : 14+20]
	if ip[0] != 0x45 || ip[9] != 6 {
		t.Errorf("ip header = %x, want IPv4/TCP", ip[:10])
	}
	storedIP := binary.BigEndian.Uint16(ip[10:12])
	ipCopy := append([]byte{}, ip...)
	ipCopy[10], ipCopy[11] = 0, 0
	if ipChecksum(ipCopy) != storedIP {
		t.Error("IPv4 header checksum invalid")
	}
	if checksum(ip) != 0 {
		t.Error("IPv4 header checksum does not verify to zero")
	}
	payload := frame[14+20+20:]
	want, _ := base64.StdEncoding.DecodeString(r.TLSProbes[0].ServerHelloRawBase64)
	if !bytes.Equal(payload, want) {
		t.Errorf("pcap payload = %x, want verbatim %x", payload, want)
	}
	// Server port in the TCP header is the real scan port.
	tcp := frame[14+20 : 14+20+20]
	if binary.BigEndian.Uint16(tcp[0:2]) != 443 {
		t.Errorf("pcap src port = %d, want 443", binary.BigEndian.Uint16(tcp[0:2]))
	}
	storedTCP := binary.BigEndian.Uint16(tcp[16:18])
	tcpCopy := append([]byte{}, tcp...)
	tcpCopy[16], tcpCopy[17] = 0, 0
	if tcpChecksum(ip[12:16], ip[16:20], tcpCopy, payload) != storedTCP {
		t.Error("TCP checksum invalid")
	}
}

func TestVerifyMissingSignature(t *testing.T) {
	dir := t.TempDir()
	r := sampleResult() // never signed
	bundleDir := filepath.Join(dir, "bundle")
	if err := Write(bundleDir, r); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := Verify(bundleDir); err == nil {
		t.Fatal("Verify unsigned bundle: want error, got nil")
	}
}

func TestReadErrors(t *testing.T) {
	if _, err := Read(""); err == nil {
		t.Error("Read empty path: want error")
	}
	if _, err := Read(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("Read missing path: want error")
	}
}
