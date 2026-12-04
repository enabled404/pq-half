# pq-half — Design Contract (v1.1.0)

This document is the contract every package in this repo builds against.
If code and this document disagree, the document wins unless the document
is wrong about a verifiable fact, in which case fix the document first and
say so in the commit message.

## 0. Goal and non-goals

pq-half proves, adversarially, whether a host is actually post-quantum or
only half-migrated. It does not ask the server if it is post-quantum. It
tries to make it not be post-quantum, and shows the transcript when it
succeeds.

- It is a prober, not a scanner of source code. No regex, no CBOM, no
  dashboard, no wrapper around testssl.sh or OpenSSL.
- It drives the ClientHello itself (raw TLS records) and parses the
  NEGOTIATED group from the ServerHello key_share extension, never the
  offered list. `crypto/tls` is used only where a completed handshake is
  required (reading the certificate chain), and always with an explicit
  `CurvePreferences` list, never defaults.
- Every claim is backed by bytes in the proof bundle: ClientHello bytes,
  ServerHello bytes, KEXINIT lists, certificate chain. If a claim cannot
  be backed by bytes, the tool reports UNKNOWN or NOT-PROBED and says why.
- No invented numbers anywhere. README examples come from real runs.

## 1. Language and toolchain

Go 1.27.4. Only dependencies: the standard library plus
`golang.org/x/crypto` (SSH client; curve25519; `ssh` package). No other
external dependencies in v1. `go vet` and `gofmt` clean, `go test ./...`
green.

Why Go: `crypto/tls` (X25519MLKEM768, `ConnectionState.CurveID`),
`crypto/mlkem` (FIPS 203), `crypto/mldsa` (FIPS 204), `crypto/x509`
(ML-DSA certificates parse and create correctly — verified 2026-12-04:
Go 1.27.4 serves an ML-DSA-44 cert over X25519MLKEM768 and the client
sees `SignatureAlgorithm: ML-DSA-44`). Rust/rustls was considered and
rejected for v1: the lab servers and the prober share one stdlib, and
the ML-DSA x509 story is already proven in Go.

## 2. Package layout and ownership

```
cmd/pq-half/        CLI: scan, verify, lab, version            (owner: B)
internal/probe/     shared types (DO NOT change without updating this doc)
internal/dial/      TCP dialling with HTTP CONNECT proxy support (coordinator)
internal/tlsprobe/  raw ClientHello crafting, ServerHello parse,
                    cert-chain probe                            (owner: A)
internal/sshprobe/  raw SSH KEXINIT parse, SSH dials           (owner: B)
internal/grade/     grade decision trees, per-role verdicts    (owner: A)
internal/bundle/    bundle write/read, fingerprint, sign/verify (owner: B)
internal/scan/      orchestrator: run matrix, assemble result  (owner: B)
internal/lab/       ground-truth lab servers + test helpers    (owner: C)
testdata/           generated test certs/keys (test-only, checked in)
```

The outcome types live in internal/probe: `probe.TLSOutcome` and
`probe.SSHOutcome`. `tlsprobe.TLSOutcome` and `sshprobe.SSHOutcome`
are aliases for them. Public APIs (exact signatures — build against
these):

```go
// internal/dial
func ProxyFor(host string) string // "" when direct; else proxy host:port (never credentials)
func DialContext(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error)
// internal/tlsprobe
func ProbeTLS(ctx context.Context, host string, port int, timeout time.Duration) (probe.TLSOutcome, error)
type TLSOutcome = probe.TLSOutcome
// internal/sshprobe
func ProbeSSH(ctx context.Context, host string, port int, timeout time.Duration) (probe.SSHOutcome, error)
type SSHOutcome = probe.SSHOutcome
// internal/grade
func GradeTLS(o probe.TLSOutcome) (probe.Grade, []probe.RoleVerdict)
func GradeSSH(o probe.SSHOutcome) (probe.Grade, []probe.RoleVerdict)
// internal/bundle
func Write(dir string, r *probe.ScanResult) error        // writes bundle.json, transcript.txt, probe .bin files, bundle.pcap
func Read(path string) (*probe.ScanResult, error)        // reads bundle.json from a file or a bundle dir
func Fingerprint(r *probe.ScanResult) string             // hex SHA-256 over the canonical payload
func Verify(path string) (*probe.ScanResult, error)      // recompute fingerprint + signature check
// internal/scan
type Options struct {
    Host string; Port int; SSH bool; SSHPort int
    Timeout time.Duration
    ProofBundleDir string // "" means no bundle written
    SigningKeyPath string // "" means default ~/.config/pq-half/signing.key
}
func Run(ctx context.Context, opts Options) (*probe.ScanResult, error)
```

`internal/scan` owns the overall grade: worst of TLS and SSH grades by
severity order CLASSICAL-ONLY > SILENT-DOWNGRADE > CLASSICAL-FALLBACK >
HYBRID-KEX-ONLY > FULL-PQ (worst wins); if either side is UNKNOWN and
the other is a real grade, the overall grade is the real grade; if both
are UNKNOWN, overall is UNKNOWN. When SSH was not requested, SSHGrade is
empty and overall == TLS grade.

## 3. TLS probe matrix

All probes connect to host:port with a fresh TCP connection, a per-probe
timeout (default 10s), SNI set to the target host, ALPN empty. Each probe
records the exact ClientHello bytes (SHA-256 in the result; full bytes in
the bundle) and the full ServerHello/HRR/alert record bytes.

| ID | Name | ClientHello | What is observed |
|----|------|-------------|------------------|
| P1 | hybrid-only | TLS 1.3 only (legacy_version 0x0303, supported_versions [0x0304]), groups [X25519MLKEM768] | negotiated group from ServerHello key_share; or HRR selected_group; or alert; or error |
| P2 | classical-only | TLS 1.3 only, groups [X25519] | does the server still accept classical KEX? |
| P3 | preference | TLS 1.3 only, groups [X25519MLKEM768, X25519] | which group does the server pick when both are offered? |
| P4 | tls12-legacy | max TLS 1.2 (legacy_version 0x0303, no supported_versions, or supported_versions [0x0303]), groups [X25519, secp256r1] | does a TLS 1.2 (classical-only by construction) path exist? NOTE: P4 additionally offers TLS 1.2 ECDHE suites (0xC02F, 0xC02B, 0xC030, 0xCCA8) after the TLS 1.3 suites, because a TLS 1.2 server cannot negotiate TLS 1.3 suites at all. |
| P5 | cert-chain | `crypto/tls` handshake, InsecureSkipVerify, explicit CurvePreferences [X25519MLKEM768, X25519], MinVersion TLS 1.3, no client cert | PeerCertificates (signature algorithms, key types), ConnectionState.CurveID (cross-check against P3; if they disagree, record it and prefer the raw P3 value), client-auth request (see below) |

Raw ClientHello construction (P1–P4): build the record by hand
(TLSPlaintext type 22, legacy version 0x0301). The exact ClientHello
bytes are stored on the probe (`ClientHelloRawBase64`) and carried in
the proof bundle; the SSH server KEXINIT payload bytes are likewise
stored (`ServerKEXInitRawBase64` on the S1 probe). Cipher suites:
[0x1301, 0x1302, 0x1303]. Extensions, in this order: server_name (SNI),
supported_groups, signature_algorithms, supported_versions (P1–P3 only),
key_share (with a real key share for every offered group: X25519
ephemeral from crypto/ecdh; ML-KEM-768 encapsulation key from
crypto/mlkem — the server must see a well-formed share or it may abort
for malformed input instead of answering the real question). The
signature_algorithms list must include the ML-DSA schemes so a PQ-cert
server can present its cert: [0x0904 (MLDSA44), 0x0905 (MLDSA65),
0x0906 (MLDSA87), 0x0807 (ed25519), 0x0804 (rsa_pss_rsae_sha256),
0x0401 (rsa_pkcs1_sha256), 0x0403 (ecdsa_secp256r1_sha256)].
Session ID: empty. Random: 32 bytes from crypto/rand.

ServerHello parsing: read TLS records until a handshake message of type
ServerHello (2) or HelloRetryRequest (same type 2 with a well-known
random value) or an alert (21). From ServerHello, parse the key_share
extension (type 51) and read the selected group. From HRR, parse the
key_share extension for selected_group. From an alert record, record the
alert code and the standard description (e.g. 40 handshake_failure, 47
illegal_parameter, 80 internal_error). If the TCP connection is reset or
no ServerHello arrives within the timeout, record a transport-error with
the OS error string. Never treat "no answer" as a grade by itself.

Client-auth detection (P5): run the `crypto/tls` handshake with no
client certificate configured. If the handshake fails with an error
containing "certificate required" (server sent CertificateRequest),
TLSClientAuth = REQUIRED. If it completes, NOT-REQUESTED. Otherwise
UNKNOWN. Record the exact error string in the probe notes (P5.Error).

Group name table (use these exact strings): 29 X25519, 23 secp256r1,
24 secp384r1, 25 secp521r1, 4588 X25519MLKEM768, 4587 SecP256r1MLKEM768,
4589 SecP384r1MLKEM1024, 514 MLKEM1024, 0x11EC is the RFC number for
X25519MLKEM768 (4588 decimal) — use decimal 4588 in JSON, name
X25519MLKEM768. Unknown groups render as `unknown(0x....)`.

## 4. SSH probe matrix

| ID | Name | What is done | What is observed |
|----|------|--------------|------------------|
| S1 | kexinit-advertisement | raw TCP: read server version string + KEXINIT, parse the name-lists | server KEX algorithms, server host-key algorithms, ciphers, MACs (verbatim lists) |
| S2 | mlkem-only | x/crypto/ssh dial, KeyExchanges [mlkem768x25519-sha256] | does the KEX complete? negotiated KEX (from the client: it is the only offer, so completion proves server support) |
| S3 | pq-hostkey | two dials: (a) HostKeyAlgorithms [ssh-mldsa44-ed25519] only; (b) HostKeyAlgorithms [ssh-mldsa44-ed25519, ssh-ed25519] | (a) fail = no PQ host key; (b) negotiated host-key algorithm — if ed25519 when mldsa was offered first, the preference was silently downgraded |
| S4 | classical-only | x/crypto/ssh dial, KeyExchanges [curve25519-sha256] | does a classical-only KEX still succeed? |

Notes:
- S1 is raw: implement the SSH binary packet framing (uint32 length,
  padding, payload) and parse the KEXINIT payload (cookie + 10
  name-lists). Do not send a client KEXINIT first; read the server's.
  The server sends its version string first, then KEXINIT.
- S2–S4 use golang.org/x/crypto/ssh. Host key verification callback
  must ACCEPT any host key and record its algorithm and fingerprint
  (this is a prober, not a client that trusts the server — never verify
  against known_hosts). The negotiated KEX and host-key algorithm come
  from the ssh package's negotiated values where exposed; where the
  package does not expose them, derive them from the S1 advertisement
  intersected with the client's offer (RFC 4253 section 7.1, first
  match wins) and record that derivation in the probe notes.
- x/crypto/ssh v0.59.0 does NOT support the composite ssh-mldsa44-ed25519
  host-key algorithm. Consequence, documented honestly: a dial with
  HostKeyAlgorithms [ssh-mldsa44-ed25519] will fail even against a server
  that offers it, with an error from the ssh package (unknown algorithm).
  S3(a) therefore distinguishes "server offers mldsa" (S1 list) from
  "client could complete with mldsa" (not possible in v1). The SSH
  FULL-PQ grade in v1 is advertisement-level only: see section 5.
- Timeouts: same per-probe timeout as TLS. Never leave a half-open SSH
  connection hanging; close it.

## 5. Grade decision trees

### TLS overall grade (inputs P1–P5)

1. If P1 did not negotiate hybrid AND P2 negotiated classical
   → CLASSICAL-ONLY. (No PQ KEX at all.)
2. Else if P3 negotiated group is classical (server picked X25519 while
   X25519MLKEM768 was offered first) → SILENT-DOWNGRADE. (The server
   steers clients to classical even when PQ is available.)
3. Else (P1 negotiated hybrid, P3 picked hybrid):
   - Let authPQ = leaf certificate signature algorithm is ML-DSA,
     SLH-DSA, or a hybrid composite carrying one.
   - If authPQ AND P2 failed AND P4 failed → FULL-PQ.
   - If authPQ AND (P2 succeeded OR P4 succeeded) → CLASSICAL-FALLBACK.
   - If NOT authPQ → HYBRID-KEX-ONLY.
4. Contradictions → UNKNOWN with evidence: P1 failed but P3 picked
   hybrid; P1 and P2 both failed; every probe errored. Record the exact
   contradiction in the role verdict detail.

### SSH overall grade (inputs S1–S4)

1. If the server KEX list (S1) contains no mlkem768x25519-sha256
   → CLASSICAL-ONLY.
2. Else if the negotiated host-key algorithm is ssh-mldsa44-ed25519 AND
   S4 (classical-only) failed → FULL-PQ (advertisement-level in v1, see
   note below).
3. Else if the negotiated host-key algorithm is ssh-mldsa44-ed25519 AND
   S4 succeeded → CLASSICAL-FALLBACK.
4. Else (host key is classical): if S3(b) negotiated a classical host
   key while ssh-mldsa44-ed25519 was offered first → SILENT-DOWNGRADE.
   If S3(b) was not run or was inconclusive → HYBRID-KEX-ONLY.

Note on SSH FULL-PQ in v1: because x/crypto/ssh cannot complete a
handshake with an ssh-mldsa44-ed25519 host key, the SSH FULL-PQ grade
rests on KEXINIT advertisement plus a successful mlkem KEX (S2) plus
the server advertising the PQ host-key algorithm (S1). The bundle marks
this with `ssh_full_pq_handshake_completed: false` in the SSH role
verdict detail. The README states this limitation plainly. Do not fake
a completed handshake.

### Per-role verdict vocabularies

- key-exchange: `PQ` (hybrid negotiated), `CLASSICAL` (only classical
  negotiates), `PREFERS-CLASSICAL` (server picks classical when both
  offered), `UNKNOWN`.
- server-authentication: `PQ` (leaf cert PQ-signed), `CLASSICAL` (leaf
  cert classical), `UNKNOWN`.
- client-authentication: `REQUIRED` (server demands a client cert),
  `NOT-REQUESTED`, `UNKNOWN`. (TLS only in v1; SSH client-auth is
  NOT-PROBED — see below.)
- signing: TLS: same value as server-authentication (cert signature
  algorithms) with the chain detail. SSH: `PQ` (negotiated host key is
  PQ), `CLASSICAL` (negotiated host key is classical),
  `ADVERTISED-ONLY` (server lists a PQ host-key algorithm but the
  handshake could not be completed in v1), `NOT-PROBED`.

SSH client-auth role in v1: NOT-PROBED with the reason "v1 does not
attempt SSH user authentication; the role is reported as NOT-PROBED,
not as a pass". Do not invent a verdict.

## 6. Proof bundle

`pq-half scan --proof-bundle <dir>` writes:

```
<dir>/
  bundle.json      canonical ScanResult (see below)
  transcript.txt   human-readable transcript of every probe
  probe-p1-clienthello.bin
  probe-p1-serverhello.bin
  ... (one .bin per probe direction that produced bytes)
  bundle.pcap      pcap of the exact application bytes exchanged
                   (synthesised L2/L3/L4 headers, real ports, real
                   timestamps; the TLS/SSH payload bytes are verbatim)
```

- Fingerprint: SHA-256 hex over the canonical JSON of the ScanResult
  with the fields `fingerprint`, `signature`, `signer_public_key` and
  `started_at` removed. Canonical JSON = `encoding/json` of the struct
  (field order is declaration order; no maps in the hashed struct).
  The fingerprint deliberately covers ALL evidence, including the
  per-run random transcript bytes (fresh ClientHello random and
  ephemeral key shares, fresh ServerHello random, server KEXINIT
  cookie) and `DurationMs`. Consequence: two live scans of the same
  server never produce byte-identical fingerprints. The determinism
  guarantee is therefore stated precisely: (a) the grade and the
  per-role verdicts and negotiated values are identical across runs;
  (b) the fingerprint is identical across two runs only after the
  per-run fields are normalised (ClientHelloSHA256 /
  ClientHelloRawBase64 / ServerHelloSHA256 / ServerHelloRawBase64 /
  KEXInitSHA256 / ServerKEXInitRawBase64 / DurationMs) — that is what
  the lab determinism test asserts; (c) re-running `verify` on an
  untouched bundle always reproduces the same hash and verdict, which
  is the replayability guarantee.
- Signing: Ed25519. Keypair at `--signing-key` or
  `~/.config/pq-half/signing.key` (generated on first run, 0600).
  `signature` = base64(Ed25519.Sign(privateKey, fingerprintBytes))
  where fingerprintBytes is the raw 32-byte SHA-256 digest.
  `signer_public_key` = base64(public key). `verify` recomputes the
  fingerprint from the bundle content, checks it equals the stored
  fingerprint, then verifies the Ed25519 signature.
- `pq-half verify <bundle.json|bundle-dir>` exits 0 and prints
  "bundle valid, fingerprint <hex>, verdict <grade>" on success, and
  exits non-zero with the exact mismatch on any failure. Re-running
  `verify` on an untouched bundle must reproduce the same hash and
  verdict every time (test this).
- Transcript: one section per probe, with offered/negotiated values,
  the alert or error string, and the SHA-256 of each byte blob. No
  timestamps inside the hashed payload (timestamps live in
  `started_at`, which is excluded from the fingerprint).

## 7. CLI

```
pq-half scan <host> [--port 443] [--ssh] [--ssh-port 22]
                    [--timeout 10s] [--json] [--proof-bundle <dir>]
                    [--signing-key <path>]
pq-half gate <host> --min-grade <grade> [--port 443] [--ssh]
                    [--ssh-port 22] [--timeout 10s] [--json]
pq-half log append <bundle> [--log <file>]
pq-half log verify [logfile]
pq-half verify <bundle.json | bundle-dir>
pq-half lab [--filter <name>] [--json]
pq-half version
```

- Default output is a human report: per-role verdicts, the grade, and
  the one-line evidence for each probe. `--json` prints the ScanResult
  JSON to stdout.
- `scan` exits 0 when a grade was determined, 2 when the grade is
  UNKNOWN (probes could not determine it), 1 on usage/transport errors
  that prevented any probe from running.
- `gate` exits 0 only when the host's overall grade meets or beats
  `--min-grade` in the strictness order FULL-PQ > HYBRID-KEX-ONLY >
  CLASSICAL-FALLBACK > SILENT-DOWNGRADE > CLASSICAL-ONLY. UNKNOWN and
  unreachable hosts always fail. `--min-grade` is required.
- `log append` verifies the bundle first (invalid bundles are
  refused) and appends it to an append-only, hash-chained JSONL log
  (default `~/.config/pq-half/log.jsonl`). `log verify` recomputes
  the chain and names the exact broken entry, if any.
- `lab` spins up the ground-truth lab (section 8), runs the full suite,
  and prints PASS/FAIL per case. Exit non-zero if any case fails.

## 8. Ground-truth lab (internal/lab)

Lab servers, all on 127.0.0.1 with ephemeral ports, all using stdlib
crypto/tls (Go 1.27.4, ML-KEM + ML-DSA verified working 2026-12-04):

| Server | Config | Expected TLS grade |
|--------|--------|--------------------|
| lab-classical | CurvePreferences [X25519], RSA-2048 cert, TLS 1.2 allowed | CLASSICAL-ONLY |
| lab-hybrid-kex | CurvePreferences [X25519MLKEM768, X25519], RSA-2048 cert, TLS 1.2 allowed | HYBRID-KEX-ONLY |
| lab-silent-downgrade | per-connection CurvePreferences via GetConfigForClient (classical whenever the client offered it, hybrid only otherwise), RSA-2048 cert | SILENT-DOWNGRADE |
| lab-classical-fallback | CurvePreferences [X25519MLKEM768, X25519], ML-DSA-44 cert, TLS 1.2 allowed | CLASSICAL-FALLBACK |
| lab-full-pq | CurvePreferences [X25519MLKEM768], ML-DSA-44 cert, MinVersion TLS 1.3 | FULL-PQ |

Lab SSH servers (x/crypto/ssh):

| Server | Config | Expected SSH grade |
|--------|--------|--------------------|
| lab-ssh-classical | KEX [curve25519-sha256], host key Ed25519 | CLASSICAL-ONLY |
| lab-ssh-hybrid-kex | KEX [mlkem768x25519-sha256, curve25519-sha256], host key Ed25519 | HYBRID-KEX-ONLY (without S3b) / SILENT-DOWNGRADE (with S3b) |
| lab-ssh-full-pq | raw KEXINIT-only server advertising mlkem768x25519-sha256 and ssh-mldsa44-ed25519 | FULL-PQ (advertisement-level; handshake not completed — see section 5 note) |

Test certificates are generated at test time with crypto/mldsa and
crypto/x509 (no checked-in private keys; testdata/ holds only the
generation code and, if needed, public fixtures).

Known lab limitations (verified 2026-12-04):
- The silent-downgrade server cannot use a static
  `CurvePreferences [X25519, X25519MLKEM768]`: Go 1.27.4 stdlib
  sorts PQ groups ahead of classical ones in a TLS 1.3 server
  (`handshake_server_tls13.go`, draft-ietf-tls-key-share-prediction-01
  §4), so that static config negotiates the hybrid group. The lab
  instead picks CurvePreferences per connection via
  `GetConfigForClient` from the offered groups (classical whenever
  offered, hybrid only otherwise). Same observable behaviour the
  design wants.
- TLS 1.2 + an ML-DSA-44 certificate cannot complete in Go 1.27.4
  stdlib: the handshake fails with server alert 80 (internal error).
  `lab-classical-fallback` therefore records P4 as alert 80, not a
  completed TLS 1.2 handshake, and still grades CLASSICAL-FALLBACK
  via P2. The P4 evidence there is "server attempted TLS 1.2 and
  failed on its own certificate", not "TLS 1.2 path works".

Lab API (used by the `lab` CLI subcommand, owner B calls it, owner C
implements it — exact signatures, do not change):

```go
// internal/lab
func Run(filter string) (Report, error)
type Report struct { Cases []CaseResult }
type CaseResult struct {
    Name     string // e.g. "lab-full-pq"
    Expected probe.Grade
    Got      probe.Grade
    Pass     bool
    Detail   string
}
```

`Run("")` runs every case. `Run("full-pq")` runs cases whose name
contains the filter substring. Each case spins up its server(s) on
127.0.0.1 ephemeral ports, runs the real prober against them, and
asserts the grade and the per-role verdicts. Tests:
`go test ./...` must include, for every grade in section 5, at least
one test that spins up the matching lab server, runs the real prober
against it, and asserts the grade and the per-role verdicts. Plus a
bundle round-trip test (scan → write → verify → same fingerprint and
verdict) and a determinism test (scan the same lab server twice →
same grade, same per-role verdicts and negotiated values, and same
fingerprint after normalising the per-run random fields — see
section 6).

## 9. Honesty rules

- No invented numbers. README examples must be pasted from real runs.
- If a probe cannot run (target unreachable, port closed, protocol
  error), the grade is UNKNOWN and the error string is shown. Never
  upgrade UNKNOWN to a real grade.
- The README has a "What v1 does not do" section listing: SSH
  client-auth not probed; SSH FULL-PQ is advertisement-level only
  (x/crypto/ssh lacks ssh-mldsa44-ed25519); no QUIC, no IKEv2, no
  DTLS; middlebox-strip simulation is a client-side offer test, not a
  man-in-the-middle (we never intercept traffic).
- Every external claim in the README (e.g. "Cloudflare serves
  X25519MLKEM768") must cite the run that proved it, with the date.

## 10. Proxies (HTTP CONNECT) and vantage point

When `HTTPS_PROXY` / `https_proxy` is set and the target is not
loopback and does not match `NO_PROXY`, all probe connections tunnel
through the proxy with an HTTP CONNECT request (`internal/dial`).
A CONNECT tunnel is byte-transparent only when the proxy relays the
TCP stream verbatim. An intercepting proxy terminates TLS itself, and
then the negotiated group, the certificate chain and the KEXINIT lists
the prober observes are the proxy's, not the target's. The proxy
host:port (never credentials) is recorded in `ScanResult.ProxyUsed`
and in the bundle transcript, so a bundle always says how it was
reached — and a grade is only origin-attributable when the observed
chain is the origin's. Lab targets (127.0.0.1) always dial direct. A
proxy that refuses CONNECT (non-200) surfaces as a transport error on
the probe, never as a grade.

Correction, 2026-12-05: the build sandbox's egress proxy
(`hatch-egress-proxy:3128`) intercepts TLS even on CONNECT tunnels.
The Dec 4-5 live scans of cloudflare.com, example.com, wikipedia.org,
microsoft.com, github.com, apple.com and amazon.com observed
certificates re-issued by `CN=Hatch Sandbox Egress CA`, so those
grades describe the proxy-terminated handshake, not the origins. The
checked-in cloudflare bundle proves it: its `tls_cert_chain` is
issued by that CA. Origin-attributable results from this sandbox exist
only for hosts presenting a real origin chain (amazonaws.com and
doubleclick.net in the census). The README's live-verification
section was corrected the same day. The lab is unaffected: it runs
against local servers, never through a proxy.
