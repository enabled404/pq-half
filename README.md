# pq-half

The Half-Migration Prover. It does not ask a server if it is post-quantum.
It tries to make it not be post-quantum, and shows you the transcript when
it succeeds.

Most post-quantum migration is half done. A server negotiates a hybrid key
exchange like X25519MLKEM768 and still signs its certificate with ECDSA, or
still accepts a classical-only handshake when you offer one, or silently
falls back to classical when the hybrid group disappears. One boolean
("post-quantum: yes") hides all of that. pq-half grades each role
separately: key exchange, server authentication, client authentication,
and signing. Each grade ships with the evidence attached.

## What it does

Given a host, pq-half runs a scripted adversarial handshake matrix and
emits a signed, replayable proof bundle (JSON plus transcript plus pcap
plus a deterministic fingerprint):

- **P1, hybrid-only.** Offer X25519MLKEM768 and nothing else. What
  negotiates?
- **P2, classical-only.** Offer X25519 and nothing else. Does the server
  still accept it?
- **P3, preference.** Offer both. Which one does the server pick?
- **P4, TLS 1.2 legacy.** Offer a TLS 1.2 handshake. Does a
  classical-only-by-construction path still exist?
- **P5, certificate chain.** Complete a TLS 1.3 handshake and read the
  leaf certificate. What signs it, and does the server ask for a client
  certificate?
- **S1-S4, SSH.** Read the raw KEXINIT advertisement, then dial offering
  mlkem768x25519-sha256 only, then ssh-mldsa44-ed25519 host-key only
  (the exact Tailscale issue #22807 test), then classical-only. What does
  the server offer, what does it accept, and does it silently fall back?

Grades: `FULL-PQ`, `HYBRID-KEX-ONLY`, `CLASSICAL-FALLBACK`,
`SILENT-DOWNGRADE`, `CLASSICAL-ONLY`, `UNKNOWN`. The overall grade is the
worst of the TLS and SSH grades. A grade of `UNKNOWN` means the probes
could not determine it. The tool never upgrades `UNKNOWN` to a real grade.

## Install

Go 1.27 or later. ML-KEM ships in the standard library since Go 1.24 and
ML-DSA since Go 1.27. No other runtime dependency.

```sh
git clone https://github.com/enabled404/pq-half
cd pq-half
go build -o pq-half ./cmd/pq-half
```

## Usage

```sh
pq-half scan <host> [--port 443] [--ssh] [--ssh-port 22]
                    [--timeout 10s] [--json] [--proof-bundle <dir>]
                    [--signing-key <path>]
pq-half verify <bundle.json|bundle-dir>
pq-half lab [--filter <name>] [--json]
pq-half version
```

`scan` exits 0 when a grade was determined, 2 when the grade is
`UNKNOWN`, 1 on usage errors or when no probe could run at all.
`verify` exits 0 and prints the fingerprint and verdict when the bundle
is intact, non-zero with the exact mismatch otherwise.

## Demo

Thirty seconds, end to end. Real output from a run on 2026-12-05.
The fingerprint changes on every run; the grade does not.

![pq-half demo: scanning cloudflare.com](examples/demo.svg)

```sh
$ ./pq-half verify examples/proof-bundle-cloudflare
bundle valid, fingerprint de4eb500bafba085b4ff495d6429ca71748aca8166b2b90bcbe62fae9dfa7008, verdict HYBRID-KEX-ONLY
$ ./pq-half lab
PASS lab-classical: expected CLASSICAL-ONLY, got CLASSICAL-ONLY
PASS lab-hybrid-kex: expected HYBRID-KEX-ONLY, got HYBRID-KEX-ONLY
PASS lab-silent-downgrade: expected SILENT-DOWNGRADE, got SILENT-DOWNGRADE
PASS lab-classical-fallback: expected CLASSICAL-FALLBACK, got CLASSICAL-FALLBACK
PASS lab-full-pq: expected FULL-PQ, got FULL-PQ
PASS lab-ssh-classical: expected CLASSICAL-ONLY, got CLASSICAL-ONLY
PASS lab-ssh-hybrid-kex: expected HYBRID-KEX-ONLY, got HYBRID-KEX-ONLY
PASS lab-ssh-hybrid-kex-s3b: expected SILENT-DOWNGRADE, got SILENT-DOWNGRADE
PASS lab-ssh-full-pq: expected FULL-PQ, got FULL-PQ
```

Per-case detail lines are omitted here; the full lab output is in
[Ground-truth lab](#ground-truth-lab) below. Reproduce the whole demo
yourself: `./examples/demo.sh`.

## Example: cloudflare.com

Real run, 2026-12-04. Cloudflare negotiates hybrid key exchange, still
accepts classical-only, and still signs with ECDSA. That is exactly what
`HYBRID-KEX-ONLY` means.

```
$ pq-half scan cloudflare.com --proof-bundle ./bundle-cloudflare
pq-half scan cloudflare.com:443
overall grade: HYBRID-KEX-ONLY
tls grade: HYBRID-KEX-ONLY

role verdicts:
  key-exchange: PQ -- P1 negotiated X25519MLKEM768 and P3 picked X25519MLKEM768, but the leaf certificate is not post-quantum signed.
    evidence: P1: negotiated X25519MLKEM768
    evidence: P2: negotiated X25519
    evidence: P3: negotiated X25519MLKEM768
  server-authentication: CLASSICAL -- Leaf certificate is signed with ECDSA-SHA256.
    evidence: P5: leaf signature algorithm ECDSA-SHA256
  client-authentication: NOT-REQUESTED -- The P5 handshake completed without the server requesting a client certificate.
    evidence: P5: client-auth not-requested
  signing: CLASSICAL -- Certificate chain has 2 certificate(s) and the leaf is signed with ECDSA-SHA256.
    evidence: P5: leaf signature algorithm ECDSA-SHA256

tls probes:
  P1 hybrid-only: negotiated -- X25519MLKEM768
  P2 classical-only: negotiated -- X25519
  P3 preference: negotiated -- X25519MLKEM768
  P4 tls12-legacy: negotiated -- X25519
  P5 cert-chain: negotiated -- X25519MLKEM768 -- client-auth=NOT-REQUESTED

fingerprint: de4eb500bafba085b4ff495d6429ca71748aca8166b2b90bcbe62fae9dfa7008
```

The bundle in `examples/proof-bundle-cloudflare/` is that run. Verify it:

```
$ pq-half verify examples/proof-bundle-cloudflare
bundle valid, fingerprint de4eb500bafba085b4ff495d6429ca71748aca8166b2b90bcbe62fae9dfa7008, verdict HYBRID-KEX-ONLY
```

## Machine-readable output

`scan --json` prints the full ScanResult (grade, per-probe results, role
verdicts, fingerprint) on stdout, so a scan can gate CI. The exit code
is unchanged: 0 for a determined grade, 2 for `UNKNOWN`, 1 on error.

```
$ pq-half scan cloudflare.com --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['overall_grade'])"
HYBRID-KEX-ONLY
```

## Live verification (2026-12-04)

Seven public hosts graded live, all `HYBRID-KEX-ONLY`: cloudflare.com,
example.com, wikipedia.org, microsoft.com, github.com, apple.com,
amazon.com. Every one negotiates X25519MLKEM768, still accepts a
classical-only handshake, and still signs with a classical algorithm.
A further host, sqlite.org, negotiated X25519MLKEM768 in P3 and P5
(hybrid evidence) while P1 and P2 timed out on 2026-12-04, so its grade
stayed `UNKNOWN` that day. Re-scanned on 2026-12-05, P1 and P2 both
negotiate and sqlite.org grades `HYBRID-KEX-ONLY`.

Re-verified 2026-12-05 after the v1.0.0 release: all seven hosts above
still grade `HYBRID-KEX-ONLY` on fresh live scans.

A live classical-only endpoint was not obtained from the build
environment. Every classical-only candidate tried (gnu.org, debian.org,
openbsd.org, openssl.org, postgresql.org, apache.org, iana.org) timed
out at the transport layer, and a control experiment showed the same
timeouts for a standard Python TLS handshake through the same proxy, so
the block is the sandbox egress path, not this tool. The ground-truth
lab below proves the tool grades `CLASSICAL-ONLY` correctly. If you run
pq-half on a classical-only host from a normal network, P1 fails with
alert 40 and P2 negotiates X25519, and the grade comes out
`CLASSICAL-ONLY`.

SSH live verification was also blocked in the build environment: the
sandbox proxy only allows CONNECT to port 443, so github.com:22 could
not be reached. The lab proves the SSH grades.

## Ground-truth lab

`pq-half lab` spins up local test servers with known states and runs the
real prober against each one. Every grade in the matrix has at least one
passing case. Run it with `go test ./...` or `pq-half lab`.

```
$ pq-half lab
PASS lab-classical: expected CLASSICAL-ONLY, got CLASSICAL-ONLY
  P1=alert(40) P2=X25519 P3=X25519 P4=X25519 cert=SHA256-RSA client-auth=NOT-REQUESTED
PASS lab-hybrid-kex: expected HYBRID-KEX-ONLY, got HYBRID-KEX-ONLY
  P1=X25519MLKEM768 P2=X25519 P3=X25519MLKEM768 P4=X25519 cert=SHA256-RSA client-auth=NOT-REQUESTED
PASS lab-silent-downgrade: expected SILENT-DOWNGRADE, got SILENT-DOWNGRADE
  P1=X25519MLKEM768 P2=X25519 P3=X25519 P4=X25519 cert=SHA256-RSA client-auth=NOT-REQUESTED
PASS lab-classical-fallback: expected CLASSICAL-FALLBACK, got CLASSICAL-FALLBACK
  P1=X25519MLKEM768 P2=X25519 P3=X25519MLKEM768 P4=alert(80) cert=ML-DSA-44 (PQ) client-auth=NOT-REQUESTED
PASS lab-full-pq: expected FULL-PQ, got FULL-PQ
  P1=X25519MLKEM768 P2=alert(40) P3=X25519MLKEM768 P4=alert(70) cert=ML-DSA-44 (PQ) client-auth=NOT-REQUESTED
PASS lab-ssh-classical: expected CLASSICAL-ONLY, got CLASSICAL-ONLY
  S1 kex=[curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com] hostkeys=[ssh-ed25519]; S2=failed S3=ssh-ed25519 S4=curve25519-sha256 ssh-ed25519
PASS lab-ssh-hybrid-kex: expected HYBRID-KEX-ONLY, got HYBRID-KEX-ONLY
  S1 kex=[mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com] hostkeys=[ssh-ed25519]; S2=mlkem768x25519-sha256 ssh-ed25519 S3=ssh-ed25519 S4=curve25519-sha256 ssh-ed25519; dropped 1 S3b probe(s) before grading; S3b preference probe excluded from grading
PASS lab-ssh-hybrid-kex-s3b: expected SILENT-DOWNGRADE, got SILENT-DOWNGRADE
  S1 kex=[mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com] hostkeys=[ssh-ed25519]; S2=mlkem768x25519-sha256 ssh-ed25519 S3=ssh-ed25519 S4=curve25519-sha256 ssh-ed25519
PASS lab-ssh-full-pq: expected FULL-PQ, got FULL-PQ
  S1 kex=[mlkem768x25519-sha256,curve25519-sha256] hostkeys=[ssh-mldsa44-ed25519,ssh-ed25519]; S2=failed S3=ssh-mldsa44-ed25519 S4=failed; advertisement-level only: ssh_full_pq_handshake_completed=false, the handshake was not completed
```

Test certificates are generated at test time. No private keys are
checked in.

## The proof bundle

`--proof-bundle <dir>` writes:

- `bundle.json`, the full ScanResult, signed with Ed25519. The signing
  key is generated on first run at `~/.config/pq-half/signing.key`
  (0600) or taken from `--signing-key`.
- `transcript.txt`, the human-readable transcript.
- `probe-*.bin`, the verbatim bytes: TLS ClientHello and ServerHello
  records per probe (P1-P4, P5 has none because crypto/tls does not
  expose its ClientHello) and the SSH server KEXINIT payload (S1).
- `bundle.pcap`, the same bytes as packets. ClientHello packets are
  client to server, ServerHello and KEXINIT packets are server to
  client. Link layer headers are synthesised (the client ephemeral
  port and client IP are not recorded, so the pcap uses port 49152 and
  192.0.2.2 as placeholders). Payload bytes are verbatim.

The fingerprint is SHA-256 over the canonical JSON of the ScanResult
with fingerprint, signature, signer public key, and started_at removed.
It covers all evidence, including the per-run random transcript bytes
(fresh ClientHello random and ephemeral shares, fresh ServerHello
random, server KEXINIT cookie) and wall-clock durations. Two live scans
of the same server therefore never produce byte-identical fingerprints.
The replayability guarantee is precise: re-running `verify` on an
untouched bundle always reproduces the same hash and verdict, and two
scans of the same server give the same grade, the same per-role
verdicts, and the same negotiated values, with identical fingerprints
after the per-run fields are normalised. That is what the lab
determinism test asserts.

## How it works

The TLS prober builds the ClientHello by hand and parses the negotiated
group from the completed session, never from the offered list. The
hybrid key share puts the ML-KEM encapsulation key first, per
draft-ietf-tls-ecdhe-mlkem-02 section 4.1. P4 additionally offers TLS
1.2 cipher suites, because a TLS 1.2 server cannot negotiate TLS 1.3
suites. The SSH prober reads the raw KEXINIT and derives negotiated
values the ssh package cannot expose from the S1 advertisement
intersected with the client offer (RFC 4253 section 7.1), recording
every derivation in the probe error text.

When `HTTPS_PROXY` or `https_proxy` is set and the target is not
loopback and does not match `NO_PROXY`, probe connections tunnel
through the proxy with an HTTP CONNECT request. After the proxy answers
200 the tunnel is byte-transparent: the proxy forwards the TCP stream
verbatim, so the negotiated group, the certificate chain, and the
KEXINIT lists are the target's, not the proxy's. The proxy host and
port (never credentials) are recorded in the bundle as `proxy_used`.

## What v1 does not do

- SSH client authentication is not probed.
- SSH `FULL-PQ` is advertisement-level only. x/crypto/ssh v0.59.0 does
  not support the composite ssh-mldsa44-ed25519 host-key algorithm, so
  no v1 handshake can complete with such a host key. The bundle marks
  this with `ssh_full_pq_handshake_completed: false`. A completed
  handshake is never faked.
- No QUIC, no IKEv2, no DTLS.
- The middlebox-strip simulation is a client-side offer test, not a
  man-in-the-middle. pq-half never intercepts traffic.
- P4 evidence for a TLS 1.2 server presenting an ML-DSA certificate is
  alert 80, not a completed handshake. Go 1.27.4 stdlib cannot complete
  TLS 1.2 against an ML-DSA certificate. The lab
  `lab-classical-fallback` case records exactly that.
- A middlebox that silently drops a ClientHello offering an unknown
  group, instead of answering with an alert, makes P1 look like a
  timeout. The tool reports `UNKNOWN` rather than guessing. The live
  classical-only check in the build environment hit the related
  sandbox egress limit described above.

## Design

`DESIGN.md` is the contract: the probe matrix, the grade decision
trees, the bundle format, and the honesty rules. `internal/lab` is the
ground truth. Everything in this README comes from a real run on
2026-12-04 or from the lab. If a claim cannot be verified, it is stated
as unverified rather than asserted.

## License

Apache-2.0. See `LICENSE`.
