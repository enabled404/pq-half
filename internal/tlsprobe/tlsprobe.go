package tlsprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/dial"
	"github.com/enabled404/pq-half/internal/probe"
)

// TLSOutcome is the result of the TLS probe matrix (P1–P5). It is an
// alias for probe.TLSOutcome so grade.GradeTLS(o tlsprobe.TLSOutcome)
// and callers using probe.TLSOutcome refer to the same type.
type TLSOutcome = probe.TLSOutcome

// defaultTimeout is the per-probe timeout used when the caller passes a
// non-positive timeout (DESIGN.md section 3: default 10s).
const defaultTimeout = 10 * time.Second

// postHandshakeReadTimeout bounds the P5 client-auth probe: after a
// successful handshake we read once to learn whether the server closes
// the connection or sends a fatal alert (the TLS 1.3 client-auth signal,
// see probeCertChain). A server that does not request a client cert
// simply waits for application data, so this read times out.
const postHandshakeReadTimeout = time.Second

// rawProbeSpec is one raw ClientHello probe (P1–P4).
type rawProbeSpec struct {
	id              string
	name            string
	groups          []uint16
	cipherSuites    []uint16
	maxVersion      uint16
	includeVersions bool
}

// ProbeTLS runs the TLS probe matrix P1–P5 against host:port (DESIGN.md
// sections 2–3). Each probe uses a fresh TCP connection, a per-probe
// timeout, SNI set to the target host, and an empty ALPN. Individual
// probe failures are recorded in the returned outcome (transport errors
// verbatim, never upgraded to a grade); error is non-nil only for invalid
// arguments or a cancelled parent context before any probe could run.
func ProbeTLS(ctx context.Context, host string, port int, timeout time.Duration) (probe.TLSOutcome, error) {
	if strings.TrimSpace(host) == "" {
		return probe.TLSOutcome{}, fmt.Errorf("tlsprobe: empty host")
	}
	if port < 1 || port > 65535 {
		return probe.TLSOutcome{}, fmt.Errorf("tlsprobe: invalid port %d", port)
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if err := ctx.Err(); err != nil {
		return probe.TLSOutcome{}, err
	}

	specs := []rawProbeSpec{
		{id: "P1", name: "hybrid-only", groups: []uint16{GroupX25519MLKEM768}, cipherSuites: tls13CipherSuites, maxVersion: versionTLS13, includeVersions: true},
		{id: "P2", name: "classical-only", groups: []uint16{GroupX25519}, cipherSuites: tls13CipherSuites, maxVersion: versionTLS13, includeVersions: true},
		{id: "P3", name: "preference", groups: []uint16{GroupX25519MLKEM768, GroupX25519}, cipherSuites: tls13CipherSuites, maxVersion: versionTLS13, includeVersions: true},
		{id: "P4", name: "tls12-legacy", groups: []uint16{GroupX25519, GroupSecP256r1}, cipherSuites: append(append([]uint16{}, tls13CipherSuites...), tls12CipherSuites...), maxVersion: versionTLS12, includeVersions: false},
	}

	outcome := probe.TLSOutcome{ClientAuth: "UNKNOWN"}
	for _, spec := range specs {
		outcome.Probes = append(outcome.Probes, probeRaw(ctx, host, port, timeout, spec))
	}
	p3 := findProbe(outcome.Probes, "P3")
	p5, chain := probeCertChain(ctx, host, port, timeout, p3)
	outcome.Probes = append(outcome.Probes, p5)
	outcome.CertChain = chain
	outcome.ClientAuth = clientAuthFromP5(p5)
	return outcome, nil
}

func findProbe(probes []probe.TLSProbe, id string) *probe.TLSProbe {
	for i := range probes {
		if probes[i].ID == id {
			return &probes[i]
		}
	}
	return nil
}

func clientAuthFromP5(p5 probe.TLSProbe) string {
	// The client-auth verdict is carried in the P5 probe's Error field
	// (see clientAuthMarker); it may follow a curve-mismatch note, so
	// search the whole field rather than anchoring on a prefix.
	if strings.Contains(p5.Error, clientAuthMarker+"REQUIRED") {
		return "REQUIRED"
	}
	if strings.Contains(p5.Error, clientAuthMarker+"NOT-REQUESTED") {
		return "NOT-REQUESTED"
	}
	return "UNKNOWN"
}

// clientAuthMarker prefixes the client-auth verdict stored in the P5
// probe's Error field. probeCertChain records the verdict there because
// probe.TLSProbe has no dedicated client-auth field; the marker keeps the
// verdict machine-readable while the rest of Error stays human-readable.
const clientAuthMarker = "client-auth="

// probeRaw runs one raw ClientHello probe (P1–P4) on a fresh connection.
func probeRaw(ctx context.Context, host string, port int, timeout time.Duration, spec rawProbeSpec) probe.TLSProbe {
	start := time.Now()
	p := probe.TLSProbe{
		ID:                spec.id,
		Name:              spec.name,
		OfferedGroups:     append([]uint16{}, spec.groups...),
		OfferedGroupNames: groupNames(spec.groups),
		MaxVersion:        spec.maxVersion,
	}
	finish := func() probe.TLSProbe {
		p.DurationMs = time.Since(start).Milliseconds()
		return p
	}

	hello, err := buildClientHello(host, spec.groups, spec.cipherSuites, spec.maxVersion, spec.includeVersions)
	if err != nil {
		p.Outcome = "transport-error"
		p.Error = err.Error()
		return finish()
	}
	sum := sha256.Sum256(hello)
	p.ClientHelloSHA256 = hex.EncodeToString(sum[:])
	p.ClientHelloRawBase64 = base64.StdEncoding.EncodeToString(hello)

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial.DialContext(probeCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		p.Outcome = classifyTransportError(err)
		p.Error = err.Error()
		return finish()
	}
	defer conn.Close()
	deadline := start.Add(timeout)
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(hello); err != nil {
		p.Outcome = classifyTransportError(err)
		p.Error = err.Error()
		return finish()
	}

	resp, err := readServerResponse(conn)
	if err != nil {
		p.Outcome = classifyTransportError(err)
		p.Error = err.Error()
		return finish()
	}
	p.ServerHelloSHA256 = sha256Hex(resp.raw)
	p.ServerHelloRawBase64 = base64.StdEncoding.EncodeToString(resp.raw)
	switch resp.kind {
	case "serverhello":
		p.Outcome = "negotiated"
		p.NegotiatedGroup = resp.group
		p.NegotiatedGroupName = GroupName(resp.group)
		p.NegotiatedVersion = resp.version
		p.NegotiatedCipher = resp.cipher
		if resp.version == versionTLS12 {
			// TLS 1.2 has no key_share extension; the negotiated group
			// lives in the ServerKeyExchange message that follows.
			// Best effort only, bounded by a short read deadline: the
			// ServerHello result stands even if this fails.
			if g, ok := huntTLS12Group(conn, deadline, resp.raw); ok {
				p.NegotiatedGroup = g
				p.NegotiatedGroupName = GroupName(g)
			}
		}
	case "helloretry":
		p.Outcome = "hello-retry"
		p.HelloRetryGroup = resp.group
		p.HelloRetryGroupName = GroupName(resp.group)
		p.NegotiatedVersion = resp.version
		p.NegotiatedCipher = resp.cipher
	case "alert":
		p.Outcome = "alert"
		p.Alert = resp.alert
		p.AlertDescription = AlertDescription(resp.alert)
	}
	return finish()
}

// huntTLS12Group reads the records following a TLS 1.2 ServerHello
// looking for a ServerKeyExchange (handshake type 12) carrying an ECDHE
// named group. It stops after a few records or a short deadline; the
// caller keeps the ServerHello result regardless. firstRecord is the raw
// ServerHello record bytes (header + payload): servers commonly
// coalesce Certificate and ServerKeyExchange into that same record, so
// it is scanned first before reading further records.
func huntTLS12Group(conn net.Conn, deadline time.Time, firstRecord []byte) (uint16, bool) {
	if len(firstRecord) > 5 && firstRecord[0] == 22 {
		if g, found := scanHandshakeMessages(firstRecord[5:]); found {
			return g, true
		}
	}
	short := time.Now().Add(time.Second)
	if short.After(deadline) {
		short = deadline
	}
	_ = conn.SetReadDeadline(short)
	defer conn.SetReadDeadline(deadline)
	for i := 0; i < 4; i++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return 0, false
		}
		length := int(binary.BigEndian.Uint16(header[3:5]))
		if length > 65535 {
			return 0, false
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return 0, false
		}
		if header[0] != 22 {
			continue
		}
		if g, found := scanHandshakeMessages(payload); found {
			return g, true
		}
	}
	return 0, false
}

// scanHandshakeMessages walks every handshake message in one TLS
// record payload. It returns the ECDHE named group of a ServerKeyExchange
// message when one is present; found is true when a ServerKeyExchange
// was located at all (group 0 means it was not an ECDHE named-curve
// exchange, so the caller should stop looking).
func scanHandshakeMessages(payload []byte) (uint16, bool) {
	for off := 0; off+4 <= len(payload); {
		hsType := payload[off]
		hsLen := int(payload[off+1])<<16 | int(payload[off+2])<<8 | int(payload[off+3])
		if off+4+hsLen > len(payload) {
			return 0, false
		}
		if hsType == 12 { // ServerKeyExchange
			body := payload[off+4 : off+4+hsLen]
			if len(body) >= 3 && body[0] == 3 { // named_curve
				return binary.BigEndian.Uint16(body[1:3]), true
			}
			return 0, true
		}
		off += 4 + hsLen
	}
	return 0, false
}

// probeCertChain runs P5: a crypto/tls handshake with InsecureSkipVerify,
// explicit CurvePreferences [X25519MLKEM768, X25519], MinVersion TLS 1.3,
// no client certificate. It captures the peer certificate chain and the
// negotiated CurveID, cross-checks the CurveID against P3, and detects
// client-authentication requests. It returns the probe record and the
// peer certificate chain (nil when the handshake did not complete).
func probeCertChain(ctx context.Context, host string, port int, timeout time.Duration, p3 *probe.TLSProbe) (probe.TLSProbe, []probe.CertInfo) {
	start := time.Now()
	p := probe.TLSProbe{
		ID:                "P5",
		Name:              "cert-chain",
		OfferedGroups:     []uint16{GroupX25519MLKEM768, GroupX25519},
		OfferedGroupNames: []string{GroupName(GroupX25519MLKEM768), GroupName(GroupX25519)},
		MaxVersion:        versionTLS13,
	}
	finish := func() probe.TLSProbe {
		p.DurationMs = time.Since(start).Milliseconds()
		return p
	}
	// The P5 ClientHello is produced inside crypto/tls, which does not
	// expose the raw ClientHello bytes, so there is no ClientHello hash
	// for P5; the offered parameters are documented in the probe name
	// and OfferedGroups instead. (P1–P4 carry the real hash.)
	p.ClientHelloSHA256 = ""

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rawConn, err := dial.DialContext(probeCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		p.Outcome = classifyTransportError(err)
		p.Error = clientAuthMarker + "UNKNOWN: " + err.Error()
		return finish(), nil
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		// NextProtos left empty: ALPN empty (DESIGN.md section 3).
	}
	tlsConn := tls.Client(rawConn, cfg)
	_ = tlsConn.SetDeadline(start.Add(timeout))
	err = tlsConn.HandshakeContext(probeCtx)
	if err != nil {
		_ = tlsConn.Close()
		p.Outcome = classifyTransportError(err)
		auth := "UNKNOWN"
		if isCertificateRequiredError(err) {
			auth = "REQUIRED"
		}
		p.Error = clientAuthMarker + auth + ": " + err.Error()
		return finish(), nil
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	p.Outcome = "negotiated"
	p.NegotiatedGroup = uint16(state.CurveID)
	p.NegotiatedGroupName = GroupName(uint16(state.CurveID))
	p.NegotiatedVersion = state.Version
	p.NegotiatedCipher = state.CipherSuite

	chain := make([]probe.CertInfo, 0, len(state.PeerCertificates))
	for _, cert := range state.PeerCertificates {
		chain = append(chain, certInfo(cert))
	}

	// Cross-check CurveID against P3; the raw P3 value wins on
	// disagreement (DESIGN.md section 3).
	var notes []string
	if p3 != nil {
		p3Group := p3.NegotiatedGroup
		if p3Group == 0 {
			p3Group = p3.HelloRetryGroup
		}
		if p3Group != 0 && p3Group != p.NegotiatedGroup {
			notes = append(notes, fmt.Sprintf("curve-mismatch: P3 negotiated %s (%d) but P5 CurveID is %s (%d); preferring raw P3 value",
				GroupName(p3Group), p3Group, p.NegotiatedGroupName, p.NegotiatedGroup))
		}
	}

	// Client-auth detection. In TLS 1.3 a server that requires a client
	// certificate lets the client-side handshake succeed (the client
	// sends its empty Certificate flight and its Finished first) and
	// only then aborts with a certificate_required alert, so a
	// successful handshake alone does not prove the server did not ask.
	// Verified 2026-12-04 against Go 1.27.4: with RequireAnyClientCert
	// the client handshake succeeds and the following Read fails with
	// "remote error: tls: certificate required", while a server that
	// asks for nothing leaves the connection open (read times out).
	auth, authDetail := detectClientAuth(tlsConn)
	notes = append(notes, clientAuthMarker+auth)
	if authDetail != "" {
		notes = append(notes, authDetail)
	}
	p.Error = strings.Join(notes, "; ")
	return finish(), chain
}

// detectClientAuth probes the post-handshake connection once to learn
// whether the server demanded a client certificate. It returns the
// verdict and, when there is one, the underlying read error as evidence
// (e.g. the certificate_required alert text).
func detectClientAuth(conn *tls.Conn) (auth, detail string) {
	_ = conn.SetReadDeadline(time.Now().Add(postHandshakeReadTimeout))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	switch {
	case err == nil:
		// The server sent application data: it is waiting on us, not
		// on a client certificate.
		return "NOT-REQUESTED", ""
	case isTimeoutError(err):
		// Still open and waiting for application data.
		return "NOT-REQUESTED", ""
	case isCertificateRequiredError(err):
		return "REQUIRED", "post-handshake read: " + err.Error()
	default:
		// EOF, reset, or another alert: the server closed the
		// connection right after the handshake, but the cause is not
		// established, so report UNKNOWN rather than guessing.
		return "UNKNOWN", "post-handshake read: " + err.Error()
	}
}

// isCertificateRequiredError reports whether err is (or wraps) a TLS
// certificate_required alert, in either of the forms Go produces:
// "tls: certificate required" from the handshake and "remote error:
// tls: certificate required" from a post-handshake read.
func isCertificateRequiredError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "certificate required") ||
		strings.Contains(lower, "certificate_required")
}

// certInfo converts one peer certificate into probe.CertInfo. The
// signature algorithm string is exactly as Go reports it (e.g.
// "ML-DSA-44"); IsPQ is true for ML-DSA, SLH-DSA, and hybrid composites
// carrying one.
func certInfo(cert *x509.Certificate) probe.CertInfo {
	sigAlg := cert.SignatureAlgorithm.String()
	return probe.CertInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SignatureAlgorithm: sigAlg,
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
		NotAfter:           cert.NotAfter.Format(time.RFC3339),
		IsPQ:               IsPQSignatureAlgorithm(sigAlg),
	}
}

// IsPQSignatureAlgorithm reports whether a signature algorithm string
// (as reported by Go, e.g. "ML-DSA-44") is a NIST PQC algorithm or a
// hybrid composite carrying one.
func IsPQSignatureAlgorithm(sigAlg string) bool {
	upper := strings.ToUpper(sigAlg)
	for _, marker := range []string{"ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "DILITHIUM", "SPHINCS"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

// classifyTransportError maps a dial/read/write error to a probe outcome:
// "timeout" for deadline errors, "transport-error" otherwise. The error
// string itself is always recorded verbatim in the probe.
func classifyTransportError(err error) string {
	if isTimeoutError(err) {
		return "timeout"
	}
	return "transport-error"
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// crypto/tls wraps timeouts; fall back to the message.
	return strings.Contains(strings.ToLower(err.Error()), "i/o timeout")
}

func groupNames(groups []uint16) []string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = GroupName(g)
	}
	return names
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
