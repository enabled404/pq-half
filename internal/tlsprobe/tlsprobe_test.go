package tlsprobe

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/enabled404/pq-half/internal/probe"
)

// ---------------------------------------------------------------------------
// Group names and alert descriptions
// ---------------------------------------------------------------------------

func TestGroupName(t *testing.T) {
	cases := []struct {
		id   uint16
		want string
	}{
		{29, "X25519"},
		{23, "secp256r1"},
		{24, "secp384r1"},
		{25, "secp521r1"},
		{4588, "X25519MLKEM768"},
		{4587, "SecP256r1MLKEM768"},
		{4589, "SecP384r1MLKEM1024"},
		{514, "MLKEM1024"},
		{0x1234, "unknown(0x1234)"},
		{0, "unknown(0x0000)"},
	}
	for _, tc := range cases {
		if got := GroupName(tc.id); got != tc.want {
			t.Errorf("GroupName(%d) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestAlertDescription(t *testing.T) {
	cases := []struct {
		code uint8
		want string
	}{
		{0, "close_notify"},
		{40, "handshake_failure"},
		{47, "illegal_parameter"},
		{70, "protocol_version"},
		{80, "internal_error"},
		{113, "certificate_required"},
		{99, "unknown alert (99)"},
	}
	for _, tc := range cases {
		if got := AlertDescription(tc.code); got != tc.want {
			t.Errorf("AlertDescription(%d) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestIsPQSignatureAlgorithm(t *testing.T) {
	pq := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "ML-DSA-44-Ed25519", "mldsa44"}
	for _, s := range pq {
		if !IsPQSignatureAlgorithm(s) {
			t.Errorf("IsPQSignatureAlgorithm(%q) = false, want true", s)
		}
	}
	classical := []string{"SHA256-RSA", "ECDSA-SHA256", "Ed25519", "SHA384-RSA"}
	for _, s := range classical {
		if IsPQSignatureAlgorithm(s) {
			t.Errorf("IsPQSignatureAlgorithm(%q) = true, want false", s)
		}
	}
}

// ---------------------------------------------------------------------------
// ClientHello construction
// ---------------------------------------------------------------------------

// parseBuiltHello walks a built ClientHello record and returns the
// extension types in order, the offered groups, and the key-share sizes.
func parseBuiltHello(t *testing.T, hello []byte) (extTypes []uint16, groups []uint16, shareLens []int, suites []uint16) {
	t.Helper()
	if len(hello) < 5 || hello[0] != 0x16 || hello[1] != 0x03 || hello[2] != 0x01 {
		t.Fatalf("bad record header: %x", hello[:5])
	}
	recLen := int(binary.BigEndian.Uint16(hello[3:5]))
	if len(hello) != 5+recLen {
		t.Fatalf("record length %d but %d bytes", recLen, len(hello))
	}
	body := hello[5:]
	if body[0] != 0x01 {
		t.Fatalf("handshake type %d, want 1 (ClientHello)", body[0])
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hsLen != len(body)-4 {
		t.Fatalf("handshake length %d but %d bytes", hsLen, len(body)-4)
	}
	pos := 4
	if binary.BigEndian.Uint16(body[pos:pos+2]) != 0x0303 {
		t.Fatalf("legacy_version = 0x%04x, want 0x0303", binary.BigEndian.Uint16(body[pos:pos+2]))
	}
	pos += 2 + 32 // version + random
	if body[pos] != 0 {
		t.Fatalf("session_id length %d, want 0", body[pos])
	}
	pos++
	suiteLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for i := 0; i < suiteLen; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += suiteLen
	pos += 1 + int(body[pos]) // compression methods
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd != len(body) {
		t.Fatalf("extensions end at %d, want %d", extEnd, len(body))
	}
	for pos+4 <= extEnd {
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		data := body[pos+4 : pos+4+extLen]
		pos += 4 + extLen
		extTypes = append(extTypes, typ)
		switch typ {
		case 10: // supported_groups
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			for i := 2; i < 2+listLen; i += 2 {
				groups = append(groups, binary.BigEndian.Uint16(data[i:i+2]))
			}
		case 51: // key_share
			shares := data[2:]
			for len(shares) >= 4 {
				g := binary.BigEndian.Uint16(shares[0:2])
				l := int(binary.BigEndian.Uint16(shares[2:4]))
				if len(shares) < 4+l {
					t.Fatalf("truncated key share for group %d", g)
				}
				shareLens = append(shareLens, l)
				shares = shares[4+l:]
			}
		}
	}
	return extTypes, groups, shareLens, suites
}

func TestBuildClientHelloP1(t *testing.T) {
	hello, err := buildClientHello("example.com", []uint16{4588}, tls13CipherSuites, 0x0304, true)
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	extTypes, groups, shareLens, suites := parseBuiltHello(t, hello)
	wantExt := []uint16{0, 10, 13, 43, 51}
	if len(extTypes) != len(wantExt) {
		t.Fatalf("extensions = %v, want %v", extTypes, wantExt)
	}
	for i, w := range wantExt {
		if extTypes[i] != w {
			t.Errorf("extension[%d] = %d, want %d", i, extTypes[i], w)
		}
	}
	if len(groups) != 1 || groups[0] != 4588 {
		t.Errorf("groups = %v, want [4588]", groups)
	}
	// X25519MLKEM768 share: 1184-byte ML-KEM-768 ek first, then the
	// 32-byte X25519 key (draft-ietf-tls-ecdhe-mlkem-02 section 4.1).
	if len(shareLens) != 1 || shareLens[0] != 1184+32 {
		t.Errorf("key share lengths = %v, want [1216]", shareLens)
	}
	if len(suites) != 3 || suites[0] != 0x1301 || suites[1] != 0x1302 || suites[2] != 0x1303 {
		t.Errorf("cipher suites = %x, want [1301 1302 1303]", suites)
	}
}

func TestBuildClientHelloP4(t *testing.T) {
	hello, err := buildClientHello("example.com", []uint16{29, 23}, append(append([]uint16{}, tls13CipherSuites...), tls12CipherSuites...), 0x0303, false)
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	extTypes, groups, shareLens, _ := parseBuiltHello(t, hello)
	wantExt := []uint16{0, 10, 13, 51} // no supported_versions for P4
	if len(extTypes) != len(wantExt) {
		t.Fatalf("extensions = %v, want %v", extTypes, wantExt)
	}
	for i, w := range wantExt {
		if extTypes[i] != w {
			t.Errorf("extension[%d] = %d, want %d", i, extTypes[i], w)
		}
	}
	if len(groups) != 2 || groups[0] != 29 || groups[1] != 23 {
		t.Errorf("groups = %v, want [29 23]", groups)
	}
	// X25519 share is 32 bytes, secp256r1 share is 65 bytes.
	if len(shareLens) != 2 || shareLens[0] != 32 || shareLens[1] != 65 {
		t.Errorf("key share lengths = %v, want [32 65]", shareLens)
	}
}

func TestBuildClientHelloSignatureAlgorithmsIncludeMLDSA(t *testing.T) {
	hello, err := buildClientHello("example.com", []uint16{29}, tls13CipherSuites, 0x0304, true)
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	// Find the signature_algorithms extension (type 13) and check the
	// first three schemes are ML-DSA 44/65/87 (0x0904/0x0905/0x0906).
	body := hello[5:]
	pos := 4 + 2 + 32
	pos += 1 + int(body[pos])                                // session id
	pos += 2 + int(binary.BigEndian.Uint16(body[pos:pos+2])) // suites
	pos += 1 + int(body[pos])                                // compression
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	found := false
	for pos+4 <= extEnd {
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		data := body[pos+4 : pos+4+extLen]
		pos += 4 + extLen
		if typ != 13 {
			continue
		}
		found = true
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		if listLen < 6 {
			t.Fatalf("signature_algorithms list too short: %d", listLen)
		}
		got := []uint16{
			binary.BigEndian.Uint16(data[2:4]),
			binary.BigEndian.Uint16(data[4:6]),
			binary.BigEndian.Uint16(data[6:8]),
		}
		want := []uint16{0x0904, 0x0905, 0x0906}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("signature_algorithms[%d] = 0x%04x, want 0x%04x", i, got[i], want[i])
			}
		}
	}
	if !found {
		t.Fatal("signature_algorithms extension not found")
	}
}

// ---------------------------------------------------------------------------
// ServerHello / HRR / alert parsing with hand-built byte sequences
// ---------------------------------------------------------------------------

// buildServerHelloRecord builds a TLS record carrying a ServerHello (or
// HRR when hrr is true) with the given key_share group, supported
// version, and cipher suite.
func buildServerHelloRecord(t *testing.T, group, version, cipher uint16, hrr bool) []byte {
	t.Helper()
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version
	if hrr {
		body = append(body, helloRetryRandom[:]...)
	} else {
		random := make([]byte, 32)
		if _, err := rand.Read(random); err != nil {
			t.Fatalf("random: %v", err)
		}
		body = append(body, random...)
	}
	body = append(body, 0x00) // session_id_echo length 0
	body = append(body, byte(cipher>>8), byte(cipher))
	body = append(body, 0x00) // compression method
	var ext []byte
	// supported_versions (43): selected version.
	ext = append(ext, 0x00, 0x2b, 0x00, 0x02, byte(version>>8), byte(version))
	// key_share (51).
	if hrr {
		ext = append(ext, 0x00, 0x33, 0x00, 0x02, byte(group>>8), byte(group))
	} else {
		share := make([]byte, 32)
		ext = append(ext, 0x00, 0x33, 0x00, 0x24, byte(group>>8), byte(group), 0x00, 0x20)
		ext = append(ext, share...)
	}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	handshake := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{0x16, 0x03, 0x01, byte(len(handshake) >> 8), byte(len(handshake))}
	record = append(record, handshake...)
	return record
}

func buildAlertRecord(code uint8) []byte {
	return []byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, code}
}

func pipeWith(t *testing.T, chunks ...[]byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		for _, c := range chunks {
			if _, err := server.Write(c); err != nil {
				return
			}
		}
	}()
	return client
}

func TestParseServerHello(t *testing.T) {
	rec := buildServerHelloRecord(t, 4588, 0x0304, 0x1301, false)
	conn := pipeWith(t, rec)
	defer conn.Close()
	resp, err := readServerResponse(conn)
	if err != nil {
		t.Fatalf("readServerResponse: %v", err)
	}
	if resp.kind != "serverhello" {
		t.Errorf("kind = %q, want serverhello", resp.kind)
	}
	if resp.group != 4588 {
		t.Errorf("group = %d, want 4588", resp.group)
	}
	if resp.version != 0x0304 {
		t.Errorf("version = 0x%04x, want 0x0304", resp.version)
	}
	if resp.cipher != 0x1301 {
		t.Errorf("cipher = 0x%04x, want 0x1301", resp.cipher)
	}
	if !bytes.Equal(resp.raw, rec) {
		t.Errorf("raw record not preserved")
	}
}

func TestParseHelloRetryRequest(t *testing.T) {
	rec := buildServerHelloRecord(t, 29, 0x0304, 0x1301, true)
	conn := pipeWith(t, rec)
	defer conn.Close()
	resp, err := readServerResponse(conn)
	if err != nil {
		t.Fatalf("readServerResponse: %v", err)
	}
	if resp.kind != "helloretry" {
		t.Errorf("kind = %q, want helloretry", resp.kind)
	}
	if resp.group != 29 {
		t.Errorf("group = %d, want 29 (selected_group)", resp.group)
	}
}

func TestParseAlert(t *testing.T) {
	for _, code := range []uint8{40, 47, 70, 80} {
		conn := pipeWith(t, buildAlertRecord(code))
		resp, err := readServerResponse(conn)
		conn.Close()
		if err != nil {
			t.Fatalf("readServerResponse (alert %d): %v", code, err)
		}
		if resp.kind != "alert" || resp.alert != code {
			t.Errorf("alert = kind %q code %d, want alert %d", resp.kind, resp.alert, code)
		}
	}
}

func TestReadServerResponseSkipsChangeCipherSpec(t *testing.T) {
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	rec := buildServerHelloRecord(t, 4588, 0x0304, 0x1302, false)
	conn := pipeWith(t, ccs, rec)
	defer conn.Close()
	resp, err := readServerResponse(conn)
	if err != nil {
		t.Fatalf("readServerResponse: %v", err)
	}
	if resp.kind != "serverhello" || resp.group != 4588 || resp.cipher != 0x1302 {
		t.Errorf("resp = %+v, want serverhello group 4588 cipher 0x1302", resp)
	}
}

func TestReadServerResponseEOF(t *testing.T) {
	client, server := net.Pipe()
	server.Close()
	_, err := readServerResponse(client)
	client.Close()
	if err == nil {
		t.Fatal("readServerResponse on EOF = nil error, want an error")
	}
}

func TestParseServerHelloTruncated(t *testing.T) {
	if _, err := parseServerHello([]byte{0x03, 0x03}, nil); err == nil {
		t.Error("parseServerHello(short) = nil error, want an error")
	}
	if _, err := parseServerHello(make([]byte, 34), nil); err == nil {
		t.Error("parseServerHello(no extensions) = nil error, want an error")
	}
}

// ---------------------------------------------------------------------------
// Live tests against local crypto/tls servers
// ---------------------------------------------------------------------------

func makeRSACert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate (RSA): %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func makeMLDSACert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		t.Fatalf("CreateCertificate (ML-DSA-44): %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// startTestTLSServer starts a crypto/tls server on 127.0.0.1 with an
// ephemeral port. It completes (or fails) handshakes and then drains
// until the client goes away, so a completed handshake is not torn down
// before the client has read the chain.
func startTestTLSServer(t *testing.T, cfg *tls.Config) (host string, port int, closeFn func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
				_ = tc.Handshake()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, func() { ln.Close() }
}

func probeByID(t *testing.T, out TLSOutcome, id string) probe.TLSProbe {
	t.Helper()
	for _, p := range out.Probes {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no probe %s in outcome %+v", id, out.Probes)
	return probe.TLSProbe{}
}

func TestProbeTLSInvalidArgs(t *testing.T) {
	if _, err := ProbeTLS(context.Background(), "", 443, time.Second); err == nil {
		t.Error("ProbeTLS(empty host) = nil error, want an error")
	}
	if _, err := ProbeTLS(context.Background(), "127.0.0.1", 0, time.Second); err == nil {
		t.Error("ProbeTLS(port 0) = nil error, want an error")
	}
}

func TestProbeTLSUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // now nothing listens on port

	out, err := ProbeTLS(context.Background(), "127.0.0.1", port, 2*time.Second)
	if err != nil {
		t.Fatalf("ProbeTLS: %v", err)
	}
	if len(out.Probes) != 5 {
		t.Fatalf("got %d probes, want 5", len(out.Probes))
	}
	for _, p := range out.Probes {
		if p.Outcome != "transport-error" {
			t.Errorf("probe %s outcome = %q, want transport-error", p.ID, p.Outcome)
		}
		if p.Error == "" {
			t.Errorf("probe %s has empty error, want the transport error verbatim", p.ID)
		}
	}
	if out.ClientAuth != "UNKNOWN" {
		t.Errorf("ClientAuth = %q, want UNKNOWN", out.ClientAuth)
	}
	if len(out.CertChain) != 0 {
		t.Errorf("CertChain = %v, want empty", out.CertChain)
	}
}

func TestProbeTLSHybridServer(t *testing.T) {
	cert := makeRSACert(t)
	host, port, closeFn := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:       tls.VersionTLS12,
	})
	defer closeFn()

	out, err := ProbeTLS(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeTLS: %v", err)
	}
	p1 := probeByID(t, out, "P1")
	if p1.Outcome != "negotiated" || p1.NegotiatedGroup != 4588 {
		t.Errorf("P1 = outcome %q group %d (%s), want negotiated 4588", p1.Outcome, p1.NegotiatedGroup, p1.NegotiatedGroupName)
	}
	if p1.ClientHelloSHA256 == "" || p1.ServerHelloSHA256 == "" || p1.ServerHelloRawBase64 == "" {
		t.Errorf("P1 missing hashes/raw bytes: %+v", p1)
	}
	p2 := probeByID(t, out, "P2")
	if p2.Outcome != "negotiated" || p2.NegotiatedGroup != 29 {
		t.Errorf("P2 = outcome %q group %d, want negotiated 29", p2.Outcome, p2.NegotiatedGroup)
	}
	p3 := probeByID(t, out, "P3")
	if p3.Outcome != "negotiated" || p3.NegotiatedGroup != 4588 {
		t.Errorf("P3 = outcome %q group %d, want negotiated 4588", p3.Outcome, p3.NegotiatedGroup)
	}
	p4 := probeByID(t, out, "P4")
	if p4.Outcome != "negotiated" || p4.NegotiatedVersion != 0x0303 {
		t.Errorf("P4 = outcome %q version 0x%04x, want negotiated TLS 1.2", p4.Outcome, p4.NegotiatedVersion)
	}
	p5 := probeByID(t, out, "P5")
	if p5.Outcome != "negotiated" || p5.NegotiatedGroup != 4588 {
		t.Errorf("P5 = outcome %q group %d, want negotiated 4588", p5.Outcome, p5.NegotiatedGroup)
	}
	if len(out.CertChain) != 1 {
		t.Fatalf("CertChain has %d certs, want 1", len(out.CertChain))
	}
	leaf := out.CertChain[0]
	if leaf.SignatureAlgorithm != "SHA256-RSA" {
		t.Errorf("leaf signature algorithm = %q, want SHA256-RSA", leaf.SignatureAlgorithm)
	}
	if leaf.IsPQ {
		t.Errorf("leaf IsPQ = true, want false for an RSA cert")
	}
	if out.ClientAuth != "NOT-REQUESTED" {
		t.Errorf("ClientAuth = %q, want NOT-REQUESTED", out.ClientAuth)
	}
}

func TestProbeTLSClassicalServer(t *testing.T) {
	cert := makeRSACert(t)
	host, port, closeFn := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS12,
	})
	defer closeFn()

	out, err := ProbeTLS(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeTLS: %v", err)
	}
	p1 := probeByID(t, out, "P1")
	if p1.Outcome != "alert" {
		t.Errorf("P1 = outcome %q, want alert (server has no hybrid group)", p1.Outcome)
	}
	if p1.AlertDescription == "" {
		t.Errorf("P1 alert description empty: %+v", p1)
	}
	p2 := probeByID(t, out, "P2")
	if p2.Outcome != "negotiated" || p2.NegotiatedGroup != 29 {
		t.Errorf("P2 = outcome %q group %d, want negotiated 29", p2.Outcome, p2.NegotiatedGroup)
	}
	p3 := probeByID(t, out, "P3")
	if p3.Outcome != "negotiated" || p3.NegotiatedGroup != 29 {
		t.Errorf("P3 = outcome %q group %d, want negotiated 29", p3.Outcome, p3.NegotiatedGroup)
	}
}

func TestProbeTLSFullPQServer(t *testing.T) {
	cert := makeMLDSACert(t)
	host, port, closeFn := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
	})
	defer closeFn()

	out, err := ProbeTLS(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeTLS: %v", err)
	}
	p1 := probeByID(t, out, "P1")
	if p1.Outcome != "negotiated" || p1.NegotiatedGroup != 4588 {
		t.Errorf("P1 = outcome %q group %d, want negotiated 4588", p1.Outcome, p1.NegotiatedGroup)
	}
	p2 := probeByID(t, out, "P2")
	if p2.Outcome != "alert" {
		t.Errorf("P2 = outcome %q, want alert (server offers hybrid only)", p2.Outcome)
	}
	p3 := probeByID(t, out, "P3")
	if p3.Outcome != "negotiated" || p3.NegotiatedGroup != 4588 {
		t.Errorf("P3 = outcome %q group %d, want negotiated 4588", p3.Outcome, p3.NegotiatedGroup)
	}
	p4 := probeByID(t, out, "P4")
	if p4.Outcome != "alert" {
		t.Errorf("P4 = outcome %q, want alert (server requires TLS 1.3)", p4.Outcome)
	}
	p5 := probeByID(t, out, "P5")
	if p5.Outcome != "negotiated" || p5.NegotiatedGroup != 4588 {
		t.Errorf("P5 = outcome %q group %d, want negotiated 4588", p5.Outcome, p5.NegotiatedGroup)
	}
	if len(out.CertChain) != 1 {
		t.Fatalf("CertChain has %d certs, want 1", len(out.CertChain))
	}
	leaf := out.CertChain[0]
	if leaf.SignatureAlgorithm != "ML-DSA-44" {
		t.Errorf("leaf signature algorithm = %q, want ML-DSA-44", leaf.SignatureAlgorithm)
	}
	if !leaf.IsPQ {
		t.Errorf("leaf IsPQ = false, want true for an ML-DSA-44 cert")
	}
	if out.ClientAuth != "NOT-REQUESTED" {
		t.Errorf("ClientAuth = %q, want NOT-REQUESTED", out.ClientAuth)
	}
}

func TestProbeTLSClientAuthRequired(t *testing.T) {
	cert := makeRSACert(t)
	host, port, closeFn := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:       tls.VersionTLS12,
		ClientAuth:       tls.RequireAnyClientCert,
	})
	defer closeFn()

	out, err := ProbeTLS(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeTLS: %v", err)
	}
	if out.ClientAuth != "REQUIRED" {
		t.Errorf("ClientAuth = %q, want REQUIRED", out.ClientAuth)
	}
	p5 := probeByID(t, out, "P5")
	if !strings.Contains(strings.ToLower(p5.Error), "certificate required") {
		t.Errorf("P5 error %q does not record the certificate-required signal", p5.Error)
	}
}
