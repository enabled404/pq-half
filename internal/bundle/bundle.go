// Package bundle implements the pq-half proof bundle (DESIGN.md
// section 6): bundle.json, transcript.txt, per-probe .bin files and
// bundle.pcap, plus the fingerprint and Ed25519 signing/verification.
//
// Fingerprint: hex SHA-256 over the canonical JSON of the ScanResult
// with fingerprint, signature, signer_public_key and started_at
// removed. Canonical JSON is encoding/json of the struct (declaration
// field order; no maps in the hashed struct).
//
// Signing: Ed25519 keypair at --signing-key or
// ~/.config/pq-half/signing.key (generated on first run, 0600).
// signature = base64(Ed25519.Sign(privateKey, raw 32-byte fingerprint
// digest)); signer_public_key = base64(public key).
//
// The pcap is written by hand (no new dependencies): a LINKTYPE_ETHERNET
// pcap whose packets carry the exact application bytes verbatim, with
// synthesised Ethernet/IPv4/TCP headers, real server ports and real
// timestamps. The client ephemeral port and client IP are not recorded
// in ScanResult, so the pcap uses 49152 and 192.0.2.2 (TEST-NET-1) as
// documented placeholders; the server IP is resolved from the target
// host when possible, else 192.0.2.1. The transcript states this.
//
// Only the bytes carried by ScanResult can be put in the bundle: in v1
// that is the TLS ServerHello record bytes (ServerHelloRawBase64).
// ClientHello bytes and SSH KEXINIT bytes are not fields of ScanResult,
// so no .bin file or pcap packet exists for them; only their SHA-256 is
// recorded, in the probe and in the transcript.
package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/probe"
)

// Fingerprint returns the hex SHA-256 fingerprint of r: SHA-256 over
// the canonical JSON of the ScanResult with fingerprint, signature,
// signer_public_key and started_at removed.
func Fingerprint(r *probe.ScanResult) string {
	c := *r
	c.Fingerprint = ""
	c.Signature = ""
	c.SignerPublicKey = ""
	c.StartedAt = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fingerprintDigest returns the raw 32-byte SHA-256 digest behind the
// hex fingerprint.
func fingerprintDigest(r *probe.ScanResult) ([]byte, error) {
	return hex.DecodeString(Fingerprint(r))
}

// DefaultSigningKeyPath is ~/.config/pq-half/signing.key.
func DefaultSigningKeyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("bundle: cannot locate home directory for signing key: %w", err)
	}
	return filepath.Join(home, ".config", "pq-half", "signing.key"), nil
}

// LoadOrCreateSigningKey loads the Ed25519 private key at path (or the
// default path when path is ""), generating and storing a new 32-byte
// seed (0600) on first run. A 32-byte file is treated as a seed, a
// 64-byte file as a private key.
func LoadOrCreateSigningKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		var err error
		path, err = DefaultSigningKeyPath()
		if err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		if k, ok := parseSigningKeyFile(raw); ok {
			return k, nil
		}
		return nil, fmt.Errorf("bundle: signing key %s: unrecognised format (want a 32-byte seed or 64-byte private key)", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("bundle: read signing key %s: %w", path, err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("bundle: generate signing key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("bundle: create signing key directory: %w", err)
	}
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		return nil, fmt.Errorf("bundle: write signing key %s: %w", path, err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func parseSigningKeyFile(raw []byte) (ed25519.PrivateKey, bool) {
	trimmed := strings.TrimRight(string(raw), "\r\n")
	for _, b := range [][]byte{raw, []byte(trimmed)} {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), true
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), true
		}
	}
	return nil, false
}

// Sign computes the fingerprint of r, signs the raw fingerprint digest
// with the Ed25519 key at keyPath (generated on first run), and fills
// Fingerprint, Signature and SignerPublicKey on r.
func Sign(r *probe.ScanResult, keyPath string) error {
	priv, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		return err
	}
	digest, err := fingerprintDigest(r)
	if err != nil {
		return fmt.Errorf("bundle: fingerprint digest: %w", err)
	}
	r.Fingerprint = Fingerprint(r)
	sig := ed25519.Sign(priv, digest)
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	pub := priv.Public().(ed25519.PublicKey)
	r.SignerPublicKey = base64.StdEncoding.EncodeToString(pub)
	return nil
}

// Write writes the proof bundle for r into dir: bundle.json,
// transcript.txt, one probe-*.bin file per probe direction that produced
// bytes carried by the ScanResult, and bundle.pcap. It computes the
// fingerprint when it is empty; it does not sign (see Sign).
func Write(dir string, r *probe.ScanResult) error {
	if dir == "" {
		return errors.New("bundle: empty bundle directory")
	}
	if r == nil {
		return errors.New("bundle: nil ScanResult")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("bundle: create directory %s: %w", dir, err)
	}
	if r.Fingerprint == "" {
		r.Fingerprint = Fingerprint(r)
	}
	blob, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("bundle: marshal ScanResult: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.json"), append(blob, '\n'), 0o644); err != nil {
		return fmt.Errorf("bundle: write bundle.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "transcript.txt"), []byte(transcript(r)), 0o644); err != nil {
		return fmt.Errorf("bundle: write transcript.txt: %w", err)
	}
	blobs := collectBlobs(r)
	for _, b := range blobs {
		if err := os.WriteFile(filepath.Join(dir, b.name), b.payload, 0o644); err != nil {
			return fmt.Errorf("bundle: write %s: %w", b.name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.pcap"), buildPcap(r, blobs), 0o644); err != nil {
		return fmt.Errorf("bundle: write bundle.pcap: %w", err)
	}
	return nil
}

// Read reads bundle.json from a file or a bundle directory.
func Read(path string) (*probe.ScanResult, error) {
	if path == "" {
		return nil, errors.New("bundle: empty path")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("bundle: stat %s: %w", path, err)
	}
	if fi.IsDir() {
		path = filepath.Join(path, "bundle.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bundle: read %s: %w", path, err)
	}
	var r probe.ScanResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("bundle: parse %s: %w", path, err)
	}
	return &r, nil
}

// Verify reads a bundle, recomputes its fingerprint, checks it equals
// the stored fingerprint, then verifies the Ed25519 signature. It
// returns the ScanResult on success and an error naming the exact
// mismatch on failure.
func Verify(path string) (*probe.ScanResult, error) {
	r, err := Read(path)
	if err != nil {
		return nil, err
	}
	if r.Fingerprint == "" {
		return nil, errors.New("bundle: no fingerprint stored")
	}
	computed := Fingerprint(r)
	if computed != r.Fingerprint {
		return nil, fmt.Errorf("bundle: fingerprint mismatch: stored %s, computed %s", r.Fingerprint, computed)
	}
	if r.Signature == "" {
		return nil, errors.New("bundle: no signature stored")
	}
	if r.SignerPublicKey == "" {
		return nil, errors.New("bundle: no signer public key stored")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(r.SignerPublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bundle: invalid signer public key: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("bundle: invalid signature: %v", err)
	}
	digest, err := hex.DecodeString(r.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("bundle: invalid stored fingerprint: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), digest, sig) {
		return nil, errors.New("bundle: signature verification failed")
	}
	return r, nil
}

// blob is one verbatim application-bytes payload carried by the bundle.
type blob struct {
	probeID    string
	name       string // bundle file name, e.g. probe-p1-clienthello.bin
	fromClient bool   // true: client -> server; false: server -> client
	srcPort    int    // target port (server side) for pcap addressing
	payload    []byte
}

// collectBlobs returns the payload bytes carried by the ScanResult, in
// chronological order per probe: the TLS ClientHello record bytes, the
// TLS ServerHello record bytes, and the SSH server KEXINIT payload bytes,
// base64-decoded.
func collectBlobs(r *probe.ScanResult) []blob {
	var out []blob
	add := func(id, name string, fromClient bool, port int, b64 string) {
		if b64 == "" {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			return
		}
		out = append(out, blob{probeID: id, name: name, fromClient: fromClient, srcPort: port, payload: raw})
	}
	for _, p := range r.TLSProbes {
		id := strings.ToLower(p.ID)
		add(p.ID, fmt.Sprintf("probe-%s-clienthello.bin", id), true, r.Port, p.ClientHelloRawBase64)
		add(p.ID, fmt.Sprintf("probe-%s-serverhello.bin", id), false, r.Port, p.ServerHelloRawBase64)
	}
	sshPort := r.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	for _, p := range r.SSHProbes {
		id := strings.ToLower(p.ID)
		add(p.ID, fmt.Sprintf("probe-%s-kexinit.bin", id), false, sshPort, p.ServerKEXInitRawBase64)
	}
	return out
}

// transcript renders the human-readable transcript of the scan.
func transcript(r *probe.ScanResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "pq-half proof bundle transcript\n")
	fmt.Fprintf(&sb, "tool: %s %s\n", r.Tool, r.ToolVersion)
	fmt.Fprintf(&sb, "target: %s (host %s, port %d", r.Target, r.Host, r.Port)
	if r.SSHPort != 0 {
		fmt.Fprintf(&sb, ", ssh port %d", r.SSHPort)
	}
	fmt.Fprintf(&sb, ")\n")
	fmt.Fprintf(&sb, "started_at: %s\n", r.StartedAt)
	if r.ProxyUsed != "" {
		fmt.Fprintf(&sb, "proxy: %s (HTTP CONNECT tunnel, byte-transparent after establishment)\n", r.ProxyUsed)
	}
	fmt.Fprintf(&sb, "fingerprint: %s\n", r.Fingerprint)
	fmt.Fprintf(&sb, "overall grade: %s\n", r.OverallGrade)
	fmt.Fprintf(&sb, "tls grade: %s\n", r.TLSGrade)
	if r.SSHGrade != "" {
		fmt.Fprintf(&sb, "ssh grade: %s\n", r.SSHGrade)
	}
	sb.WriteString("\nRole verdicts:\n")
	for _, v := range r.RoleVerdicts {
		fmt.Fprintf(&sb, "- %s: %s -- %s\n", v.Role, v.Verdict, v.Detail)
		for _, e := range v.Evidence {
			fmt.Fprintf(&sb, "  evidence: %s\n", e)
		}
	}
	sb.WriteString("\nTLS probes:\n")
	for _, p := range r.TLSProbes {
		fmt.Fprintf(&sb, "\n[%s] %s\n", p.ID, p.Name)
		fmt.Fprintf(&sb, "  outcome: %s\n", p.Outcome)
		fmt.Fprintf(&sb, "  offered groups: %s\n", strings.Join(p.OfferedGroupNames, ", "))
		if p.NegotiatedGroupName != "" {
			fmt.Fprintf(&sb, "  negotiated group: %s (%d)\n", p.NegotiatedGroupName, p.NegotiatedGroup)
		}
		if p.HelloRetryGroupName != "" {
			fmt.Fprintf(&sb, "  hello-retry group: %s (%d)\n", p.HelloRetryGroupName, p.HelloRetryGroup)
		}
		if p.AlertDescription != "" {
			fmt.Fprintf(&sb, "  alert: %d %s\n", p.Alert, p.AlertDescription)
		}
		if p.Error != "" {
			fmt.Fprintf(&sb, "  error: %s\n", p.Error)
		}
		fmt.Fprintf(&sb, "  client_hello sha256: %s\n", p.ClientHelloSHA256)
		if p.ServerHelloSHA256 != "" {
			fmt.Fprintf(&sb, "  server_hello sha256: %s\n", p.ServerHelloSHA256)
		}
		fmt.Fprintf(&sb, "  duration_ms: %d\n", p.DurationMs)
	}
	sb.WriteString("\nTLS certificate chain:\n")
	if len(r.TLSCertChain) == 0 {
		sb.WriteString("  (none recorded)\n")
	}
	for _, c := range r.TLSCertChain {
		fmt.Fprintf(&sb, "  subject=%s issuer=%s signature=%s public_key=%s pq=%v not_after=%s\n",
			c.Subject, c.Issuer, c.SignatureAlgorithm, c.PublicKeyAlgorithm, c.IsPQ, c.NotAfter)
	}
	fmt.Fprintf(&sb, "TLS client auth: %s\n", r.TLSClientAuth)
	sb.WriteString("\nSSH probes:\n")
	if len(r.SSHProbes) == 0 {
		sb.WriteString("  (SSH not probed)\n")
	}
	for _, p := range r.SSHProbes {
		fmt.Fprintf(&sb, "\n[%s] %s\n", p.ID, p.Name)
		fmt.Fprintf(&sb, "  outcome: %s\n", p.Outcome)
		if len(p.ClientOfferedKEX) > 0 {
			fmt.Fprintf(&sb, "  client offered kex: %s\n", strings.Join(p.ClientOfferedKEX, ", "))
		}
		if len(p.ClientOfferedHostKeys) > 0 {
			fmt.Fprintf(&sb, "  client offered host keys: %s\n", strings.Join(p.ClientOfferedHostKeys, ", "))
		}
		if len(p.ServerKEX) > 0 {
			fmt.Fprintf(&sb, "  server kex: %s\n", strings.Join(p.ServerKEX, ", "))
		}
		if len(p.ServerHostKeyAlgos) > 0 {
			fmt.Fprintf(&sb, "  server host key algorithms: %s\n", strings.Join(p.ServerHostKeyAlgos, ", "))
		}
		if len(p.ServerCiphers) > 0 {
			fmt.Fprintf(&sb, "  server ciphers: %s\n", strings.Join(p.ServerCiphers, ", "))
		}
		if p.NegotiatedKEX != "" {
			fmt.Fprintf(&sb, "  negotiated kex: %s\n", p.NegotiatedKEX)
			if p.ID == "S2" || p.ID == "S4" {
				sb.WriteString("  note: negotiated kex derived -- it was the sole client offer, so completion proves server support (DESIGN.md section 4).\n")
			}
		}
		if p.NegotiatedHostKeyAlgo != "" {
			fmt.Fprintf(&sb, "  negotiated host key algorithm: %s\n", p.NegotiatedHostKeyAlgo)
		}
		if p.KEXInitSHA256 != "" {
			fmt.Fprintf(&sb, "  kexinit sha256: %s\n", p.KEXInitSHA256)
		}
		if p.Error != "" {
			fmt.Fprintf(&sb, "  error: %s\n", p.Error)
		}
		fmt.Fprintf(&sb, "  duration_ms: %d\n", p.DurationMs)
	}
	sb.WriteString("\nNotes:\n")
	sb.WriteString("- SSH FULL-PQ in v1 is advertisement-level only: x/crypto/ssh v0.59.0 does not\n")
	sb.WriteString("  support the composite ssh-mldsa44-ed25519 host-key algorithm, so no v1\n")
	sb.WriteString("  handshake can complete with such a host key (DESIGN.md section 5). The\n")
	sb.WriteString("  bundle marks this with ssh_full_pq_handshake_completed: false in the SSH\n")
	sb.WriteString("  role verdict detail; a completed handshake is never faked.\n")
	sb.WriteString("- Per-probe .bin files carry the verbatim bytes: TLS ClientHello and\n")
	sb.WriteString("  ServerHello records (P1–P4; P5 has none, crypto/tls does not expose\n")
	sb.WriteString("  its ClientHello) and the SSH server KEXINIT payload (S1).\n")
	sb.WriteString("- bundle.pcap: payload bytes are verbatim. ClientHello packets are\n")
	sb.WriteString("  client->server, ServerHello and KEXINIT packets are server->client.\n")
	sb.WriteString("- bundle.pcap: payload bytes are verbatim. L2/L3/L4 headers are synthesised:\n")
	sb.WriteString("  the client ephemeral port and client IP are not recorded in ScanResult, so\n")
	sb.WriteString("  the pcap uses client port 49152 and client IP 192.0.2.2 (TEST-NET-1) as\n")
	sb.WriteString("  placeholders; the server IP is the resolved target address when DNS\n")
	sb.WriteString("  succeeds, else 192.0.2.1.\n")
	return sb.String()
}

// ---- pcap (written by hand, LINKTYPE_ETHERNET, microsecond timestamps) ----

func buildPcap(r *probe.ScanResult, blobs []blob) []byte {
	var out bytes.Buffer
	// Global header, little-endian (magic 0xa1b2c3d4).
	writeU32(&out, 0xa1b2c3d4)
	writeU16(&out, 2) // version major
	writeU16(&out, 4) // version minor
	writeU32(&out, 0) // thiszone
	writeU32(&out, 0) // sigfigs
	writeU32(&out, 65535)
	writeU32(&out, 1) // LINKTYPE_ETHERNET

	base := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, r.StartedAt); err == nil {
		base = t
	}
	serverIP := resolveServerIP(r.Host)
	clientIP := net.ParseIP("192.0.2.2").To4()
	for i, b := range blobs {
		ts := base.Add(time.Duration(i) * time.Millisecond)
		var frame []byte
		if b.fromClient {
			frame = buildEthernetFrame(clientIP, serverIP, 49152, uint16(b.srcPort), b.payload)
		} else {
			frame = buildEthernetFrame(serverIP, clientIP, uint16(b.srcPort), 49152, b.payload)
		}
		writeU32(&out, uint32(ts.Unix()))
		writeU32(&out, uint32(ts.Nanosecond()/1000))
		writeU32(&out, uint32(len(frame)))
		writeU32(&out, uint32(len(frame)))
		out.Write(frame)
	}
	return out.Bytes()
}

func writeU16(w *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.Write(b[:])
}

func writeU32(w *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.Write(b[:])
}

// resolveServerIP resolves host to an IPv4 address, falling back to
// TEST-NET-1 when DNS fails or is too slow.
func resolveServerIP(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		return net.ParseIP("192.0.2.1").To4()
	}
	return addrs[0].To4()
}

// buildEthernetFrame builds an Ethernet + IPv4 + TCP (PSH+ACK) frame
// carrying payload verbatim, with correct IPv4 and TCP checksums.
func buildEthernetFrame(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipTotal := 20 + tcpLen
	frame := make([]byte, 14+ipTotal)
	// Ethernet: dst MAC, src MAC, EtherType IPv4.
	copy(frame[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(frame[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14 : 14+20]
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotal))
	binary.BigEndian.PutUint16(ip[4:6], 1)      // identification
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8] = 64                                  // TTL
	ip[9] = 6                                   // TCP
	copy(ip[12:16], srcIP)
	copy(ip[16:20], dstIP)
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))
	tcp := frame[14+20 : 14+20+20]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 1)  // seq
	binary.BigEndian.PutUint32(tcp[8:12], 1) // ack
	tcp[12] = 0x50                           // data offset 5
	tcp[13] = 0x18                           // PSH + ACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(srcIP, dstIP, tcp, payload))
	copy(frame[14+20+20:], payload)
	return frame
}

func ipChecksum(header []byte) uint16 {
	return checksum(header)
}

func tcpChecksum(srcIP, dstIP net.IP, tcpHeader, payload []byte) uint16 {
	pseudo := make([]byte, 0, 12+len(tcpHeader)+len(payload))
	pseudo = append(pseudo, srcIP...)
	pseudo = append(pseudo, dstIP...)
	pseudo = append(pseudo, 0, 6)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(tcpHeader)+len(payload)))
	pseudo = append(pseudo, l[:]...)
	pseudo = append(pseudo, tcpHeader...)
	pseudo = append(pseudo, payload...)
	return checksum(pseudo)
}

// checksum computes the RFC 1071 Internet checksum.
func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
