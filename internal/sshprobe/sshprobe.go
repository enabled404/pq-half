// Package sshprobe implements the SSH probe matrix (S1–S4) from DESIGN.md
// section 4.
//
// S1 is raw: it reads the server version string and KEXINIT over a plain
// TCP connection and parses the name-lists verbatim. It sends a client
// version string (required by the protocol before KEXINIT is exchanged)
// but never sends a client KEXINIT first.
//
// S2–S4 use golang.org/x/crypto/ssh. The host-key callback accepts any
// host key and records its algorithm and SHA-256 fingerprint; this is a
// prober, never a client that trusts the server.
//
// Known limitation (DESIGN.md sections 4–5): x/crypto/ssh v0.59.0 does
// not support the composite ssh-mldsa44-ed25519 host-key algorithm, so
// an S3 dial offering it fails inside the ssh package even against a
// server that offers it. The exact error string is recorded, and where
// the ssh package does not expose a negotiated value it is derived from
// the S1 advertisement intersected with the client offer (RFC 4253
// section 7.1, first match in the client offer wins) and the derivation
// is recorded in the probe error text. The SSH FULL-PQ grade is
// advertisement-level only in v1.
package sshprobe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/enabled404/pq-half/internal/dial"
	"github.com/enabled404/pq-half/internal/probe"
)

// SSHOutcome is the result of the SSH probe matrix (S1–S4). It is an
// alias for probe.SSHOutcome so grade.GradeSSH(o sshprobe.SSHOutcome)
// and callers using probe.SSHOutcome refer to the same type.
type SSHOutcome = probe.SSHOutcome

// Client version string sent for S1 (and used as the ssh package client
// version for S2–S4). Sending a version string is not sending a KEXINIT.
const clientVersion = "SSH-2.0-pq-half"

const (
	kexMLKEM768x25519 = "mlkem768x25519-sha256"
	kexCurve25519     = "curve25519-sha256"
	hostKeyMLDSA44Ed  = "ssh-mldsa44-ed25519"
	hostKeyEd25519    = "ssh-ed25519"
)

// derivationNote is appended to a probe error when a negotiated value
// was derived from the S1 advertisement instead of observed from a
// completed handshake.
const derivationNote = "note: negotiated host-key algorithm derived from S1 advertisement " +
	"intersected with client offer per RFC 4253 section 7.1; handshake not completed " +
	"(x/crypto/ssh v0.59.0 does not support ssh-mldsa44-ed25519)"

// ProbeSSH runs the SSH probe matrix S1–S4 against host:port. Each probe
// has its own timeout. Probes are independent: a failure in one does not
// skip the others, so the outcome always carries per-probe evidence.
// ProbeSSH returns a non-nil error only for invalid arguments; transport
// and protocol failures are recorded in the individual probes and the
// grade is UNKNOWN.
func ProbeSSH(ctx context.Context, host string, port int, timeout time.Duration) (probe.SSHOutcome, error) {
	if strings.TrimSpace(host) == "" {
		return probe.SSHOutcome{}, errors.New("sshprobe: empty host")
	}
	if port < 1 || port > 65535 {
		return probe.SSHOutcome{}, fmt.Errorf("sshprobe: invalid port %d", port)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	outcome := probe.SSHOutcome{}
	s1 := probeS1(ctx, host, port, timeout)
	outcome.Probes = append(outcome.Probes, s1)

	// S2–S4 need the S1 advertisement for derivation when the ssh
	// package cannot expose (or cannot complete with) a value.
	s2 := probeDial(ctx, host, port, timeout, "S2", "mlkem-only",
		[]string{kexMLKEM768x25519}, nil, s1)
	outcome.Probes = append(outcome.Probes, s2)

	s3 := probeS3(ctx, host, port, timeout, s1)
	outcome.Probes = append(outcome.Probes, s3)

	s4 := probeDial(ctx, host, port, timeout, "S4", "classical-only",
		[]string{kexCurve25519}, nil, s1)
	outcome.Probes = append(outcome.Probes, s4)

	return outcome, nil
}

// kexInit is a parsed SSH_MSG_KEXINIT payload: the 16-byte cookie and
// the ten name-lists in wire order.
type kexInit struct {
	Cookie            [16]byte
	KEXAlgorithms     []string
	HostKeyAlgorithms []string
	CiphersC2S        []string
	CiphersS2C        []string
	MACsC2S           []string
	MACsS2C           []string
	CompressionC2S    []string
	CompressionS2C    []string
	LanguagesC2S      []string
	LanguagesS2C      []string
	FirstKEXFollows   bool
}

// probeS1 implements S1: raw TCP, server version string + KEXINIT parse.
func probeS1(ctx context.Context, host string, port int, timeout time.Duration) probe.SSHProbe {
	start := time.Now()
	p := probe.SSHProbe{ID: "S1", Name: "kexinit-advertisement"}
	fail := func(err error) probe.SSHProbe {
		p.DurationMs = time.Since(start).Milliseconds()
		p.Outcome = outcomeForError(ctx, err)
		p.Error = err.Error()
		return p
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial.DialContext(pctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		p.DurationMs = time.Since(start).Milliseconds()
		p.Outcome = outcomeForError(ctx, err)
		if p.Outcome == "failed" {
			p.Outcome = "transport-error"
		}
		p.Error = fmt.Sprintf("ssh: S1 dial: %v", err)
		return p
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)
	version, err := reader.ReadString('\n')
	if err != nil {
		return fail(fmt.Errorf("ssh: S1 read version string: %w", err))
	}
	version = strings.TrimRight(version, "\r\n")
	if len(version) > 255 || !strings.HasPrefix(version, "SSH-") {
		return fail(fmt.Errorf("ssh: S1 invalid server version string %q", version))
	}

	// The server may wait for our version string before sending its
	// KEXINIT. A version string is not a KEXINIT.
	if _, err := conn.Write([]byte(clientVersion + "\r\n")); err != nil {
		return fail(fmt.Errorf("ssh: S1 write client version string: %w", err))
	}

	var payload []byte
	for i := 0; i < 8; i++ {
		payload, err = readPacket(reader)
		if err != nil {
			return fail(fmt.Errorf("ssh: S1 read binary packet: %w", err))
		}
		if len(payload) == 0 {
			return fail(errors.New("ssh: S1 empty binary packet"))
		}
		if payload[0] == 20 { // SSH_MSG_KEXINIT
			break
		}
		if payload[0] == 1 { // SSH_MSG_DISCONNECT
			return fail(fmt.Errorf("ssh: S1 server disconnected: %q", payload[1:]))
		}
		payload = nil
	}
	if payload == nil || len(payload) == 0 || payload[0] != 20 {
		return fail(errors.New("ssh: S1 no KEXINIT received"))
	}

	sum := sha256.Sum256(payload)
	p.KEXInitSHA256 = hex.EncodeToString(sum[:])
	p.ServerKEXInitRawBase64 = base64.StdEncoding.EncodeToString(payload)

	ki, err := parseKEXInit(payload)
	if err != nil {
		return fail(fmt.Errorf("ssh: S1 parse KEXINIT: %w", err))
	}
	p.ServerKEX = ki.KEXAlgorithms
	p.ServerHostKeyAlgos = ki.HostKeyAlgorithms
	// No dedicated MAC field exists on probe.SSHProbe; the MAC lists are
	// parsed (and covered by tests) but not persisted in the ScanResult.
	// Ciphers: client-to-server followed by server-to-client, deduplicated.
	p.ServerCiphers = dedup(append(append([]string{}, ki.CiphersC2S...), ki.CiphersS2C...))
	p.Outcome = "advertised"
	p.DurationMs = time.Since(start).Milliseconds()
	return p
}

// readPacket reads one SSH binary packet (uint32 length, padding,
// payload) from r. No MAC is expected before key exchange.
func readPacket(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length < 5 || length > 1<<18 {
		return nil, fmt.Errorf("invalid packet length %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	paddingLen := int(buf[0])
	if paddingLen < 4 || 1+paddingLen > int(length) {
		return nil, fmt.Errorf("invalid padding length %d", paddingLen)
	}
	return buf[1 : int(length)-paddingLen], nil
}

// parseKEXInit parses an SSH_MSG_KEXINIT payload (including the leading
// message-type byte 20).
func parseKEXInit(payload []byte) (*kexInit, error) {
	if len(payload) < 1 || payload[0] != 20 {
		return nil, fmt.Errorf("not a KEXINIT packet (type %d)", firstByte(payload))
	}
	ki := &kexInit{}
	rest := payload[1:]
	if len(rest) < 16 {
		return nil, errors.New("KEXINIT too short for cookie")
	}
	copy(ki.Cookie[:], rest[:16])
	rest = rest[16:]
	lists := []*[]string{
		&ki.KEXAlgorithms, &ki.HostKeyAlgorithms,
		&ki.CiphersC2S, &ki.CiphersS2C,
		&ki.MACsC2S, &ki.MACsS2C,
		&ki.CompressionC2S, &ki.CompressionS2C,
		&ki.LanguagesC2S, &ki.LanguagesS2C,
	}
	var err error
	for _, dst := range lists {
		var s []string
		s, rest, err = readNameList(rest)
		if err != nil {
			return nil, err
		}
		*dst = s
	}
	if len(rest) < 5 {
		return nil, errors.New("KEXINIT too short for first_kex_packet_follows")
	}
	ki.FirstKEXFollows = rest[0] != 0
	return ki, nil
}

// readNameList reads one uint32-length-prefixed comma-separated name-list.
func readNameList(b []byte) ([]string, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("KEXINIT truncated name-list length")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if int(n) > len(b)-4 {
		return nil, nil, fmt.Errorf("KEXINIT name-list length %d exceeds packet", n)
	}
	raw := string(b[4 : 4+n])
	if raw == "" {
		return []string{}, b[4+n:], nil
	}
	return strings.Split(raw, ","), b[4+n:], nil
}

func firstByte(b []byte) int {
	if len(b) == 0 {
		return -1
	}
	return int(b[0])
}

// hostKeyRecorder is an ssh.HostKeyCallback that accepts any host key
// and records its algorithm and SHA-256 fingerprint.
type hostKeyRecorder struct {
	algo        string
	fingerprint string
	seen        bool
}

func (r *hostKeyRecorder) callback(_ string, _ net.Addr, key ssh.PublicKey) error {
	r.algo = key.Type()
	r.fingerprint = ssh.FingerprintSHA256(key)
	r.seen = true
	return nil
}

// probeDial runs one x/crypto/ssh dial probe (S2, S4, and the S3
// sub-dials). kex and hostKeys are the client offers; a nil hostKeys
// means the ssh package default host-key list. s1 is the S1 probe, used
// to derive a negotiated value the ssh package cannot expose.
func probeDial(ctx context.Context, host string, port int, timeout time.Duration, id, name string, kex, hostKeys []string, s1 probe.SSHProbe) probe.SSHProbe {
	start := time.Now()
	p := probe.SSHProbe{ID: id, Name: name, ClientOfferedKEX: kex, ClientOfferedHostKeys: hostKeys}
	fail := func(err error) probe.SSHProbe {
		p.DurationMs = time.Since(start).Milliseconds()
		p.Outcome = outcomeForError(ctx, err)
		p.Error = err.Error()
		return p
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rawConn, err := dial.DialContext(pctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		p.DurationMs = time.Since(start).Milliseconds()
		p.Outcome = outcomeForError(ctx, err)
		if p.Outcome == "failed" {
			p.Outcome = "transport-error"
		}
		p.Error = fmt.Sprintf("ssh: %s dial: %v", id, err)
		return p
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	defer rawConn.Close()

	rec := &hostKeyRecorder{}
	cfg := &ssh.ClientConfig{
		User:            "pq-half",
		HostKeyCallback: rec.callback,
		Timeout:         timeout,
		KeyExchanges:    kex,
	}
	if hostKeys != nil {
		cfg.HostKeyAlgorithms = hostKeys
	}
	cfg.ClientVersion = clientVersion

	conn, _, _, err := ssh.NewClientConn(rawConn, net.JoinHostPort(host, fmt.Sprint(port)), cfg)
	if err != nil {
		// The ssh package does not support ssh-mldsa44-ed25519, so a
		// dial offering it fails even against a server that offers it.
		// If S1 advertised the algorithm, derive the negotiated value
		// from S1 intersected with the client offer (RFC 4253 §7.1)
		// and say so; the handshake itself was not completed.
		if derived := deriveHostKey(s1.ServerHostKeyAlgos, hostKeys); derived != "" && rec.algo == "" {
			p.NegotiatedHostKeyAlgo = derived
			p.DurationMs = time.Since(start).Milliseconds()
			p.Outcome = outcomeForError(ctx, err)
			p.Error = err.Error() + " | " + derivationNote
			return p
		}
		if rec.seen {
			p.NegotiatedHostKeyAlgo = rec.algo
		}
		return fail(fmt.Errorf("ssh: %s handshake: %w", id, err))
	}
	defer conn.Close()
	_ = rawConn.SetDeadline(time.Time{})

	// The dial completed, so the negotiated KEX is the sole client
	// offer (completion proves server support) and the negotiated
	// host-key algorithm is the one the callback observed.
	if len(kex) == 1 {
		p.NegotiatedKEX = kex[0]
	}
	if rec.seen {
		p.NegotiatedHostKeyAlgo = rec.algo
	}
	p.Outcome = "negotiated"
	p.DurationMs = time.Since(start).Milliseconds()
	return p
}

// probeS3 implements S3 (pq-hostkey) as two dials in one probe record:
// (a) HostKeyAlgorithms [ssh-mldsa44-ed25519] only, (b)
// HostKeyAlgorithms [ssh-mldsa44-ed25519, ssh-ed25519]. The probe
// record reflects the (b) dial, which determines the negotiated host
// key; the (a) dial outcome is recorded in Error, since (a) is expected
// to fail in v1 inside x/crypto/ssh even against a server offering the
// algorithm (see package doc).
func probeS3(ctx context.Context, host string, port int, timeout time.Duration, s1 probe.SSHProbe) probe.SSHProbe {
	start := time.Now()
	offerB := []string{hostKeyMLDSA44Ed, hostKeyEd25519}
	p := probe.SSHProbe{ID: "S3", Name: "pq-hostkey", ClientOfferedHostKeys: offerB}

	a := probeDial(ctx, host, port, timeout, "S3a", "pq-hostkey-mldsa-only",
		nil, []string{hostKeyMLDSA44Ed}, s1)
	b := probeDial(ctx, host, port, timeout, "S3b", "pq-hostkey-mldsa-or-ed25519",
		nil, offerB, s1)

	p.NegotiatedHostKeyAlgo = b.NegotiatedHostKeyAlgo
	p.DurationMs = time.Since(start).Milliseconds()

	// (a) is expected to fail in v1; record its exact error string.
	errText := ""
	if a.Outcome != "negotiated" && a.Error != "" {
		errText = "(a) " + a.Error
	}
	if b.Outcome == "negotiated" {
		p.Outcome = "negotiated"
		p.Error = errText
		return p
	}
	// (b) failed: keep its error, plus the (a) error for the record.
	if b.Error != "" {
		if errText != "" {
			errText += "; (b) " + b.Error
		} else {
			errText = "(b) " + b.Error
		}
	}
	p.Error = errText
	p.Outcome = b.Outcome
	return p
}

// deriveHostKey returns the first algorithm in the client offer that
// also appears in the server advertisement (RFC 4253 section 7.1),
// or "" when there is no overlap. A nil/empty client offer means the
// ssh package default list, which cannot be derived from here.
func deriveHostKey(serverAlgos, clientOffer []string) string {
	if len(clientOffer) == 0 {
		return ""
	}
	for _, c := range clientOffer {
		for _, s := range serverAlgos {
			if c == s {
				return c
			}
		}
	}
	return ""
}

// outcomeForError maps an error to the probe outcome vocabulary: a
// context deadline is a timeout, anything else is "failed". Callers
// that know the failure was a TCP dial failure override the outcome
// to "transport-error".
func outcomeForError(ctx context.Context, err error) string {
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
		return "timeout"
	}
	return "failed"
}

// dedup returns xs with duplicates removed, preserving first-seen order.
func dedup(xs []string) []string {
	seen := make(map[string]struct{}, len(xs))
	out := xs[:0]
	for _, x := range xs {
		if _, ok := seen[x]; ok {
			continue
		}
		seen[x] = struct{}{}
		out = append(out, x)
	}
	return out
}
