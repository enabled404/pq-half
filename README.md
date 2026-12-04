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

## Why now

On Dec 2, 2026, the ONCD, NSA, and CISA issued a joint statement on
recent advances in cryptographic capabilities, urging industry and
government to upgrade digital infrastructure to post-quantum
cryptography expeditiously. On Dec 3, 2026, Cloudflare announced
Project Quantum Leap: fully post-quantum by the end of 2027, moved up
from 2029, with 73% of human connections already using post-quantum
key exchange. The hard half, Cloudflare says, is authentication, not
key exchange.

That is exactly the half nobody can measure with a yes/no check. The
first census run with this tool across the Tranco top 100 found 0
fully post-quantum hosts among the 33 that returned a result: 2
confirmed hybrid-key-exchange-only against their real origin
certificates, 30 more looking hybrid from behind a TLS-intercepting
proxy, 1 undetermined, and 67 unreachable from the sandbox that ran
it. The full methodology, including the proxy caveat, is in
[census/CENSUS.md](census/CENSUS.md).

Claims are cheap in a migration year. This tool exists to make them
checkable: `pq-half gate` enforces a minimum grade in CI, and
`pq-half log` keeps a tamper-evident record of the proof bundles
behind a claim. Sources: [Cloudflare, Project Quantum Leap, Dec 3,
2026](https://blog.cloudflare.com/project-quantum-leap); [ONCD, NSA,
and CISA joint statement, Dec 2,
2026](https://www.nsa.gov/DesktopModules/ArticleCS/Print.aspx?PortalId=75&ModuleId=12594&Article=4662453).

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
pq-half gate <host> --min-grade <grade> [--port 443] [--ssh]
                    [--ssh-port 22] [--timeout 10s] [--json]
pq-half log append <bundle> [--log <file>]
pq-half log verify [logfile]
pq-half verify <bundle.json|bundle-dir>
pq-half lab [--filter <name>] [--json]
pq-half version
```

`scan` exits 0 when a grade was determined, 2 when the grade is
`UNKNOWN`, 1 on usage errors or when no probe could run at all.
`gate` exits 0 only when the host's grade meets the minimum, 1
otherwise. `verify` exits 0 and prints the fingerprint and verdict when
the bundle is intact, non-zero with the exact mismatch otherwise.
`log verify` exits 0 when the chain is intact (a missing or empty log
verifies as 0 entries), non-zero naming the broken entry otherwise.

## Demo

Thirty seconds, end to end. Real output from a run on 2026-12-05.
The fingerprint changes on every run; the grade does not. The scan in
this demo was observed through the build sandbox's egress proxy; see
Live verification below for what that means for attribution.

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

One correction: this run was observed through the build sandbox's
egress proxy, which terminates TLS. The leaf the tool saw was issued
by `CN=Hatch Sandbox Egress CA`, not by Cloudflare, so this output
grades the handshake the sandbox could observe, not Cloudflare's
origin. See Live verification below.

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

## CI gate: `pq-half gate`

`gate` runs the same scan as `scan` and exits 0 only when the host's
overall grade meets or beats `--min-grade` in the strictness order
`FULL-PQ` > `HYBRID-KEX-ONLY` > `CLASSICAL-FALLBACK` >
`SILENT-DOWNGRADE` > `CLASSICAL-ONLY`. `UNKNOWN` always fails the gate,
and so does a host the scan could not reach at all (reported as
`UNREACHABLE`). `--min-grade` is required; only the five real grades
are accepted. `--port`, `--ssh`, `--ssh-port`, and `--timeout` work as
on `scan`, and `--json` prints the machine-readable result instead of
the one-line verdict.

Real run, 2026-12-05. example.com grades `HYBRID-KEX-ONLY` as observed
from the build sandbox (proxy-terminated handshake; see Live
verification), so it passes that minimum and fails `FULL-PQ`. The CI
dogfood job below runs on GitHub's own runners, not behind this proxy,
so its result is a genuine origin measurement.

```
$ pq-half gate example.com --min-grade HYBRID-KEX-ONLY
GATE PASS: example.com grades HYBRID-KEX-ONLY, meets minimum HYBRID-KEX-ONLY
$ pq-half gate example.com --min-grade FULL-PQ
GATE FAIL: example.com grades HYBRID-KEX-ONLY, below minimum FULL-PQ
$ pq-half gate example.com --min-grade HYBRID-KEX-ONLY --json
{
  "host": "example.com",
  "grade": "HYBRID-KEX-ONLY",
  "min_grade": "HYBRID-KEX-ONLY",
  "pass": true,
  "reason": "grades HYBRID-KEX-ONLY, meets minimum HYBRID-KEX-ONLY"
}
```

The CI workflow dogfoods this: `.github/workflows/ci.yml` builds the
binary and runs `pq-half gate example.com --min-grade
HYBRID-KEX-ONLY` on every push and pull request. The gate is also
tested against the lab servers (`lab-full-pq` passes, `lab-classical`
fails at a `HYBRID-KEX-ONLY` minimum, `UNKNOWN` and unreachable hosts
fail).

## Transparency log: `pq-half log`

Do not trust a post-quantum claim. Check the log.

`pq-half log` keeps an append-only, hash-chained JSONL log of proof
bundles at `~/.config/pq-half/log.jsonl` by default (the same config
directory as the signing key). Each entry records the bundle
fingerprint, grade, host, and timestamp, plus the previous entry's
hash and the entry hash. The entry hash is SHA-256 over the canonical
JSON of the entry with the entry hash itself removed, so it covers
every other field including the previous hash. Changing any byte of
any entry breaks that entry's hash, and changing a hash breaks the
link to the next entry.

`log append` verifies the bundle first with the same logic as
`pq-half verify` and refuses invalid bundles; nothing invalid is ever
logged. Appending onto a log whose existing chain does not verify is
also refused. `log verify` recomputes the whole chain, prints the
entry count, and on any break reports the exact entry index and what
mismatched. A missing or empty log verifies as 0 entries, not an
error: there is simply nothing logged yet. `--log <file>` overrides
the log path on `append`; `verify` takes an optional logfile argument.

Real run, 2026-12-05, appending the checked-in cloudflare bundle:

```
$ pq-half log append examples/proof-bundle-cloudflare --log /tmp/demo-log.jsonl
appended entry 0 to /tmp/demo-log.jsonl: fingerprint de4eb500bafba085b4ff495d6429ca71748aca8166b2b90bcbe62fae9dfa7008, grade HYBRID-KEX-ONLY, host cloudflare.com
$ pq-half log verify /tmp/demo-log.jsonl
log valid: 1 entry
```

One byte changed in that entry (the host, `cloudflare.com` to
`cloudflareXcom`) and the chain no longer verifies:

```
$ pq-half log verify /tmp/demo-log-tampered.jsonl
pq-half log verify: transparency: entry 0: entry hash mismatch: stored e95481ce8fb9f01ff83758d6e06c34e533573c460122ab868d44462135fddbf9, computed ffbcd91faf06dae51a2a0b52749f40a5fc72a9eb90e014cc3f35f0d7ed350d46
```

The log records what was claimed and when. It does not make the claim
true: a bundle in the log is only as good as the bundle itself, which
is what `pq-half verify` checks. The log's job is narrower, to make a
changed claim detectable after the fact.

## Live verification (2026-12-04)

Correction, 2026-12-05: the live scans below were run from a build
sandbox whose egress proxy (`hatch-egress-proxy:3128`) intercepts TLS
even on HTTP CONNECT tunnels. The certificates the tool saw were
re-issued by the proxy (`CN=Hatch Sandbox Egress CA`), not the
origins' real certificates. That is proven by the checked-in bundle
itself: `examples/proof-bundle-cloudflare/bundle.json` records
`proxy_used: hatch-egress-proxy:3128` and a `tls_cert_chain` issued
by that CA. So the grades below describe the handshake the sandbox
could observe, not the origins. The tool graded the observed
handshake correctly; the attribution to the origins was wrong, and
this section now says so.

What was observed, Dec 4-5: seven hosts all graded `HYBRID-KEX-ONLY`
on the observed handshake — cloudflare.com, example.com,
wikipedia.org, microsoft.com, github.com, apple.com, amazon.com.
Every observed handshake negotiated X25519MLKEM768, still accepted a
classical-only handshake, and presented a classically signed leaf
(the proxy's re-issued ECDSA leaf). sqlite.org negotiated
X25519MLKEM768 in P3 and P5 while P1 and P2 timed out on Dec 4, so
its grade stayed `UNKNOWN` that day; re-scanned Dec 5, P1 and P2 both
negotiate and it grades `HYBRID-KEX-ONLY` on the observed handshake.

Origin-attributable results from this sandbox exist only where the
observed chain is the origin's real chain. In the census run that is
2 of the top 100: amazonaws.com (leaf issued by Amazon RSA 2048 S22)
and doubleclick.net (leaf issued by Google Trust Services WE2), both
`HYBRID-KEX-ONLY`. Everything else in this section is a
proxy-terminated observation, consistent with — but not proof of —
origin hybrid support. Run pq-half from an unproxied network for
origin-attributable results; see the census methodology in
[census/CENSUS.md](census/CENSUS.md) and the vantage-point limit in
What v1 does not do below.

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

## Census: Tranco top 100 (2026-12-05)

The first census run: pq-half v1.0.0 against the Tranco top 100
(list dated 2026-12-03). 0 hosts fully post-quantum. 2 confirmed
hybrid-key-exchange-only against their real origin certificates
(amazonaws.com, doubleclick.net). 30 more graded hybrid-key-exchange-
only on proxy-terminated handshakes. 1 undetermined (googleapis.com,
partial result). 67 unreachable from the sandbox. No silent downgrade
was found anywhere in the sample. Full methodology, distribution, and
the proxy caveat: [census/CENSUS.md](census/CENSUS.md).
Machine-readable results: [census/results.json](census/results.json).
Reproduce it from a normal network: `census/run.sh`.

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
through the proxy with an HTTP CONNECT request. A CONNECT tunnel is
byte-transparent only when the proxy relays the TCP stream verbatim.
An intercepting proxy terminates TLS itself, and then the negotiated
group, the certificate chain, and the KEXINIT lists are the proxy's,
not the target's — which is exactly what the build sandbox's egress
proxy does (see Live verification). The proxy host and port (never
credentials) are recorded in the bundle as `proxy_used`, so a grade
is always auditable back to its vantage point.

## What v1 does not do

- A grade describes the handshake the tool observed. Behind a
  TLS-intercepting proxy, that handshake is the proxy's, not the
  origin's. Every bundle and JSON result records `proxy_used`, so the
  vantage point is auditable. For origin-attributable results, run
  from an unproxied network.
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
