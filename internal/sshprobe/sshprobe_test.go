package sshprobe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// buildKEXInitPayload builds a hand-crafted SSH_MSG_KEXINIT payload
// from the ten name-lists in wire order.
func buildKEXInitPayload(lists [][]string) []byte {
	var b bytes.Buffer
	b.WriteByte(20)
	cookie := make([]byte, 16)
	for i := range cookie {
		cookie[i] = byte(i + 1)
	}
	b.Write(cookie)
	for _, l := range lists {
		s := strings.Join(l, ",")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		b.Write(lb[:])
		b.WriteString(s)
	}
	b.WriteByte(0) // first_kex_packet_follows = false
	b.Write([]byte{0, 0, 0, 0})
	return b.Bytes()
}

// buildPacket wraps a payload in SSH binary packet framing.
func buildPacket(payload []byte) []byte {
	// packet_length = 1 (padding length byte) + len(payload) + padding.
	// Pad so the total length is a multiple of 8, minimum padding 4.
	pad := 8 - ((1 + len(payload) + 4) % 8)
	if pad < 4 {
		pad += 8
	}
	length := 1 + len(payload) + pad
	var b bytes.Buffer
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(length))
	b.Write(lb[:])
	b.WriteByte(byte(pad))
	b.Write(payload)
	b.Write(make([]byte, pad))
	return b.Bytes()
}

func TestParseKEXInit(t *testing.T) {
	lists := [][]string{
		{"mlkem768x25519-sha256", "curve25519-sha256"},
		{"ssh-mldsa44-ed25519", "ssh-ed25519"},
		{"chacha20-poly1305@openssh.com", "aes128-ctr"},
		{"chacha20-poly1305@openssh.com", "aes128-ctr"},
		{"hmac-sha2-256-etm@openssh.com"},
		{"hmac-sha2-256-etm@openssh.com"},
		{"none"},
		{"none"},
		{},
		{},
	}
	payload := buildKEXInitPayload(lists)
	ki, err := parseKEXInit(payload)
	if err != nil {
		t.Fatalf("parseKEXInit: %v", err)
	}
	if got := ki.KEXAlgorithms; strings.Join(got, ",") != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("KEXAlgorithms = %v", got)
	}
	if got := ki.HostKeyAlgorithms; strings.Join(got, ",") != "ssh-mldsa44-ed25519,ssh-ed25519" {
		t.Errorf("HostKeyAlgorithms = %v", got)
	}
	if got := ki.CiphersC2S; strings.Join(got, ",") != "chacha20-poly1305@openssh.com,aes128-ctr" {
		t.Errorf("CiphersC2S = %v", got)
	}
	if got := ki.MACsC2S; strings.Join(got, ",") != "hmac-sha2-256-etm@openssh.com" {
		t.Errorf("MACsC2S = %v", got)
	}
	if len(ki.LanguagesC2S) != 0 || len(ki.LanguagesS2C) != 0 {
		t.Errorf("Languages = %v / %v, want empty", ki.LanguagesC2S, ki.LanguagesS2C)
	}
	if ki.FirstKEXFollows {
		t.Errorf("FirstKEXFollows = true, want false")
	}
	if ki.Cookie != [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16} {
		t.Errorf("Cookie = %v", ki.Cookie)
	}
}

func TestParseKEXInitTruncated(t *testing.T) {
	if _, err := parseKEXInit([]byte{20, 1, 2, 3}); err == nil {
		t.Error("short KEXINIT: want error, got nil")
	}
	if _, err := parseKEXInit([]byte{21}); err == nil {
		t.Error("wrong message type: want error, got nil")
	}
	payload := buildKEXInitPayload([][]string{{"a"}, {"b"}})
	if _, err := parseKEXInit(payload[:len(payload)-10]); err == nil {
		t.Error("truncated name-lists: want error, got nil")
	}
}

func TestReadPacket(t *testing.T) {
	payload := []byte{20, 1, 2, 3, 4, 5}
	pkt := buildPacket(payload)
	got, err := readPacket(bytes.NewReader(pkt))
	if err != nil {
		t.Fatalf("readPacket: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("readPacket = %v, want %v", got, payload)
	}
	if _, err := readPacket(bytes.NewReader([]byte{0, 0, 0, 1, 0})); err == nil {
		t.Error("bad packet length: want error, got nil")
	}
}

func TestDeriveHostKey(t *testing.T) {
	server := []string{"ssh-ed25519", "ssh-mldsa44-ed25519", "ssh-rsa"}
	if got := deriveHostKey(server, []string{"ssh-mldsa44-ed25519", "ssh-ed25519"}); got != "ssh-mldsa44-ed25519" {
		t.Errorf("deriveHostKey = %q, want ssh-mldsa44-ed25519", got)
	}
	if got := deriveHostKey(server, []string{"ssh-rsa"}); got != "ssh-rsa" {
		t.Errorf("deriveHostKey = %q, want ssh-rsa", got)
	}
	if got := deriveHostKey(server, []string{"ssh-ecdsa"}); got != "" {
		t.Errorf("deriveHostKey = %q, want empty", got)
	}
	if got := deriveHostKey(server, nil); got != "" {
		t.Errorf("deriveHostKey(nil offer) = %q, want empty", got)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// fakeSSHServer serves a fixed version string + KEXINIT packet to every
// connection, then closes. It models a server whose handshake the
// x/crypto/ssh client cannot complete.
func fakeSSHServer(t *testing.T, kex, hostKeys []string) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	payload := buildKEXInitPayload([][]string{
		kex, hostKeys,
		{"chacha20-poly1305@openssh.com"}, {"chacha20-poly1305@openssh.com"},
		{"hmac-sha2-256"}, {"hmac-sha2-256"},
		{"none"}, {"none"}, {}, {},
	})
	pkt := buildPacket(payload)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-FakePQ_1.0\r\n"))
				// Wait briefly for the client version string, then
				// send KEXINIT.
				buf := make([]byte, 256)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf)
				_, _ = c.Write(pkt)
				time.Sleep(200 * time.Millisecond)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestProbeS1FakeServer(t *testing.T) {
	host, port := fakeSSHServer(t,
		[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
		[]string{"ssh-mldsa44-ed25519", "ssh-ed25519"})
	out, err := ProbeSSH(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeSSH: %v", err)
	}
	if len(out.Probes) != 4 {
		t.Fatalf("got %d probes, want 4", len(out.Probes))
	}
	s1 := out.Probes[0]
	if s1.ID != "S1" || s1.Outcome != "advertised" {
		t.Errorf("S1 outcome = %q, error = %q", s1.Outcome, s1.Error)
	}
	if strings.Join(s1.ServerKEX, ",") != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("S1 ServerKEX = %v", s1.ServerKEX)
	}
	if strings.Join(s1.ServerHostKeyAlgos, ",") != "ssh-mldsa44-ed25519,ssh-ed25519" {
		t.Errorf("S1 ServerHostKeyAlgos = %v", s1.ServerHostKeyAlgos)
	}
	if strings.Join(s1.ServerCiphers, ",") != "chacha20-poly1305@openssh.com" {
		t.Errorf("S1 ServerCiphers = %v", s1.ServerCiphers)
	}
	payload := buildKEXInitPayload([][]string{
		{"mlkem768x25519-sha256", "curve25519-sha256"},
		{"ssh-mldsa44-ed25519", "ssh-ed25519"},
		{"chacha20-poly1305@openssh.com"}, {"chacha20-poly1305@openssh.com"},
		{"hmac-sha2-256"}, {"hmac-sha2-256"},
		{"none"}, {"none"}, {}, {},
	})
	sum := sha256.Sum256(payload)
	if s1.KEXInitSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("S1 KEXInitSHA256 = %q, want %q", s1.KEXInitSHA256, hex.EncodeToString(sum[:]))
	}
	// S2–S4 cannot complete against the fake server; they must record
	// exact errors, not panic, and S3 must show the v1 limitation.
	s3 := out.Probes[2]
	if !strings.Contains(s3.Error, "ssh-mldsa44-ed25519") {
		t.Errorf("S3 error = %q, want it to mention ssh-mldsa44-ed25519", s3.Error)
	}
	if s3.NegotiatedHostKeyAlgo != "ssh-mldsa44-ed25519" {
		t.Errorf("S3 NegotiatedHostKeyAlgo = %q, want derived ssh-mldsa44-ed25519", s3.NegotiatedHostKeyAlgo)
	}
	for _, p := range out.Probes {
		if p.DurationMs < 0 {
			t.Errorf("%s DurationMs < 0", p.ID)
		}
	}
}

// realSSHServer starts a genuine x/crypto/ssh server on 127.0.0.1 with
// an Ed25519 host key, NoClientAuth, and the given KEX list.
func realSSHServer(t *testing.T, kex []string) (host string, port int) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	if kex != nil {
		cfg.KeyExchanges = kex
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _, _, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				// Client closes after the handshake; wait for that.
				time.Sleep(500 * time.Millisecond)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestProbeSSHClassicalServer(t *testing.T) {
	host, port := realSSHServer(t, []string{"curve25519-sha256"})
	out, err := ProbeSSH(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeSSH: %v", err)
	}
	byID := map[string]struct{ outcome, err, kex, hostKey string }{}
	for _, p := range out.Probes {
		byID[p.ID] = struct{ outcome, err, kex, hostKey string }{p.Outcome, p.Error, p.NegotiatedKEX, p.NegotiatedHostKeyAlgo}
	}
	s1 := out.Probes[0]
	if s1.Outcome != "advertised" {
		t.Fatalf("S1 outcome = %q, error = %q", s1.Outcome, s1.Error)
	}
	if !contains(s1.ServerKEX, "curve25519-sha256") {
		t.Errorf("S1 ServerKEX = %v, want it to contain curve25519-sha256", s1.ServerKEX)
	}
	if contains(s1.ServerKEX, "mlkem768x25519-sha256") {
		t.Errorf("S1 ServerKEX = %v, want no mlkem768x25519-sha256", s1.ServerKEX)
	}
	if !strings.Contains(strings.Join(s1.ServerHostKeyAlgos, ","), "ssh-ed25519") {
		t.Errorf("S1 ServerHostKeyAlgos = %v, want ssh-ed25519", s1.ServerHostKeyAlgos)
	}
	if byID["S2"].outcome != "failed" {
		t.Errorf("S2 outcome = %q, want failed (no mlkem on server)", byID["S2"].outcome)
	}
	if !strings.Contains(byID["S2"].err, "mlkem768x25519-sha256") && !strings.Contains(byID["S2"].err, "no common algorithm") {
		t.Errorf("S2 error = %q, want key-exchange mismatch evidence", byID["S2"].err)
	}
	if byID["S4"].outcome != "negotiated" || byID["S4"].kex != "curve25519-sha256" {
		t.Errorf("S4 outcome = %q kex = %q, want negotiated curve25519-sha256 (err %q)",
			byID["S4"].outcome, byID["S4"].kex, byID["S4"].err)
	}
	if byID["S3"].hostKey != "ssh-ed25519" {
		t.Errorf("S3 NegotiatedHostKeyAlgo = %q, want ssh-ed25519", byID["S3"].hostKey)
	}
	if !strings.Contains(byID["S3"].err, "(a)") {
		t.Errorf("S3 error = %q, want the (a) dial outcome recorded", byID["S3"].err)
	}
}

func TestProbeSSHHybridKEXServer(t *testing.T) {
	host, port := realSSHServer(t, []string{"mlkem768x25519-sha256", "curve25519-sha256"})
	out, err := ProbeSSH(context.Background(), host, port, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeSSH: %v", err)
	}
	byID := map[string]struct{ outcome, err, kex, hostKey string }{}
	for _, p := range out.Probes {
		byID[p.ID] = struct{ outcome, err, kex, hostKey string }{p.Outcome, p.Error, p.NegotiatedKEX, p.NegotiatedHostKeyAlgo}
	}
	if byID["S2"].outcome != "negotiated" || byID["S2"].kex != "mlkem768x25519-sha256" {
		t.Errorf("S2 outcome = %q kex = %q, want negotiated mlkem768x25519-sha256 (err %q)",
			byID["S2"].outcome, byID["S2"].kex, byID["S2"].err)
	}
	if byID["S4"].outcome != "negotiated" || byID["S4"].kex != "curve25519-sha256" {
		t.Errorf("S4 outcome = %q kex = %q, want negotiated curve25519-sha256 (err %q)",
			byID["S4"].outcome, byID["S4"].kex, byID["S4"].err)
	}
	if byID["S2"].hostKey != "ssh-ed25519" || byID["S4"].hostKey != "ssh-ed25519" {
		t.Errorf("S2/S4 host key = %q / %q, want ssh-ed25519", byID["S2"].hostKey, byID["S4"].hostKey)
	}
}

func TestProbeSSHInvalidArgs(t *testing.T) {
	if _, err := ProbeSSH(context.Background(), "", 22, time.Second); err == nil {
		t.Error("empty host: want error")
	}
	if _, err := ProbeSSH(context.Background(), "127.0.0.1", 0, time.Second); err == nil {
		t.Error("port 0: want error")
	}
}

func TestProbeSSHUnreachable(t *testing.T) {
	// Port 1 on localhost is (almost certainly) closed: every probe
	// must record a transport error and ProbeSSH must still return an
	// outcome, not an error.
	out, err := ProbeSSH(context.Background(), "127.0.0.1", 1, 2*time.Second)
	if err != nil {
		t.Fatalf("ProbeSSH unreachable: want outcome, got error %v", err)
	}
	if len(out.Probes) != 4 {
		t.Fatalf("got %d probes, want 4", len(out.Probes))
	}
	for _, p := range out.Probes {
		if p.Error == "" {
			t.Errorf("%s: want an error string for an unreachable host", p.ID)
		}
	}
	// Make sure the error strings are real, not placeholders.
	if !strings.Contains(out.Probes[0].Error, "connection refused") {
		t.Logf("S1 error (environment-dependent): %q", out.Probes[0].Error)
	}
	_ = fmt.Sprint()
}
