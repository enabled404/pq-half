# pq-half census: post-quantum migration across the Tranco top 100

First scientific census run with pq-half v1.0.0.

## Run

- **Run date:** 2026-12-05, 03:04–03:29 PKT (2026-12-04, 22:04–22:29 UTC)
- **Tool:** pq-half v1.0.0, built from `~/workspace/pq-half` with Go 1.27.4
  (`go build -o /tmp/pq-half ./cmd/pq-half`)
- **List:** Tranco top 100, ranks 1–100, extracted from the Tranco top-1m list
  dated **2026-12-03** (internal timestamp of `top-1m.csv` inside the zip),
  downloaded 2026-12-04 22:04 UTC from
  `https://tranco-list.eu/top-1m.csv.zip`.
  Note: the `https://tranco-list.eu/top-100.csv` endpoint returned 404, so the
  top-1m file was used and the first 100 rows taken. The exact list used is
  saved as `list.csv` in this directory.
- **Scan:** `/tmp/pq-half scan <host> --json --timeout 10s`, one attempt per
  host plus at most one retry for hosts that did not yield a determined grade.
  No proof bundles were written for the census; fingerprints from the JSON
  output are recorded in `results.json`.
- **Grading:** the tool's own `overall_grade` when determined. A host is
  recorded as `UNREACHABLE` when no probe produced any result (all probes
  transport-error or timed out). A host with a partial probe result and no
  determinable grade stays `UNKNOWN` (one host: googleapis.com, see below).

## Headline numbers

| | count | share of top 100 |
|---|---:|---:|
| Fully post-quantum (FULL-PQ) | 0 | 0% |
| Hybrid key exchange only (HYBRID-KEX-ONLY) | 32 | 32% |
| Silent downgrade (SILENT-DOWNGRADE) | 0 | 0% |
| Classical fallback (CLASSICAL-FALLBACK) | 0 | 0% |
| Classical only (CLASSICAL-ONLY) | 0 | 0% |
| Unknown, partial result (UNKNOWN) | 1 | 1% |
| Unreachable from this sandbox (UNREACHABLE) | 67 | 67% |

- **Reachable with a determined grade: 32 of 100.**
- **Of those 32, 0 are fully post-quantum and 32 are hybrid-key-exchange-only.**
- Among the 32 graded hosts, every one shows the same role pattern:
  key-exchange PQ (P1 negotiated X25519MLKEM768 in all 32 cases),
  server-authentication CLASSICAL, client-authentication NOT-REQUESTED,
  signing CLASSICAL.

## The caveat that matters most: the sandbox egress proxy terminates TLS

This census was run from a sandbox whose egress goes through
`hatch-egress-proxy:3128`, which performs TLS interception. Of the 32 graded
hosts, **30 presented a certificate chain issued by `CN=Hatch Sandbox Egress
CA, O=Hatch`** — i.e. the certificate the tool saw was re-issued by the proxy,
not the origin server's real certificate. Only 2 of the 32 presented a real
origin chain:

- `amazonaws.com` — leaf issued by `CN=Amazon RSA 2048 S22, O=Amazon, C=US`,
  SHA256-RSA
- `doubleclick.net` — leaf issued by `CN=WE2, O=Google Trust Services, C=US`,
  ECDSA-SHA256

Consequences, stated plainly:

1. **Server-authentication and signing verdicts for the other 30 hosts describe
   the proxy's re-issued certificate, not the origin's.** They say nothing
   reliable about the origin's real certificate.
2. **Key-exchange verdicts are also proxy-terminated.** The negotiated group
   (X25519MLKEM768 in all 32 cases) was negotiated on the client-facing
   handshake terminated by the proxy. Whether the proxy mirrors the origin's
   key-exchange support or negotiates on its own capabilities cannot be
   established from inside this sandbox.
3. **Origin-attributable hybrid key exchange is therefore confirmed for only
   2 of the top 100 in this run** (amazonaws.com and doubleclick.net). The
   other 30 "HYBRID-KEX-ONLY" results are best read as "the handshake the
   sandbox could observe negotiated hybrid KEX" — a provisional result that
   needs an unproxied re-run to attribute to the origin.

The honest summary of this run: **0 of the top 100 are confirmed fully
post-quantum, 2 are confirmed hybrid-key-exchange-only against their real
origin certificates, 30 more look hybrid from behind a TLS-intercepting
proxy, 1 is undetermined with a partial result, and 67 could not be reached
at all from this sandbox.**

## Why 67 hosts were unreachable

All 67 produced zero usable probe results. Failure modes (first attempt and
the single retry both failed):

- **48 hosts:** all 5 probes transport-error, `EOF` — the egress proxy
  connection closed immediately.
- **18 hosts:** all 5 probes timed out at the 10 s per-probe timeout
  (egress-proxy i/o timeout).
- **1 host (ezviz7.com):** 4 probes timed out, 1 transport-error.

These are sandbox egress failures, not evidence about the hosts. The same
proxy has timed out on hosts before that later scanned fine (sqlite.org
timed out on Dec 4 and scanned cleanly on Dec 5), and one host here
(amazonaws.com) failed its first attempt and graded HYBRID-KEX-ONLY on
retry. The unreachable set is therefore a property of this vantage point,
and the census must not be read as "67% of the top 100 have no TLS".

## SILENT-DOWNGRADE hunt

**No silent downgrade was found.** Zero hosts graded SILENT-DOWNGRADE, and
zero hosts graded CLASSICAL-FALLBACK or CLASSICAL-ONLY. No
`census/findings/` file was needed. The `findings/` directory is intentionally
empty; it exists for future runs.

## The one UNKNOWN host

- **googleapis.com (rank 9):** probe P1 (hybrid-only) negotiated
  X25519MLKEM768, but P2, P3, P4 and P5 all timed out at 10 s, so no overall
  grade could be determined. One probe result is not nothing, so it is
  recorded as UNKNOWN rather than UNREACHABLE. Fingerprint:
  `1ab87170958b89b1a2f39c596c0a5cb0740c9f3df94adabe0d279097c1ac1f33`.

## HYBRID-KEX-ONLY hosts (32)

google.com (1), cloudflare.com (2), amazonaws.com (3), facebook.com (4),
fbcdn.net (5), gstatic.com (7), microsoft.com (8), youtube.com (10),
apple.com (12), instagram.com (13), linkedin.com (16), twitter.com (18),
googlevideo.com (22), amazon.com (27), cloud.microsoft (32), github.com (34),
wikipedia.org (37), bing.com (44), x.com (46), doubleclick.net (48),
pinterest.com (53), icloud.com (57), adobe.com (60), wordpress.org (61),
tiktok.com (64), yahoo.com (72), spotify.com (78), opera.com (80),
vimeo.com (83), nginx.org (92), intuit.com (93), cdninstagram.com (94).

## Per-host table

| Rank | Host | Grade |
|---:|---|---|
| 1 | google.com | HYBRID-KEX-ONLY |
| 2 | cloudflare.com | HYBRID-KEX-ONLY |
| 3 | amazonaws.com | HYBRID-KEX-ONLY |
| 4 | facebook.com | HYBRID-KEX-ONLY |
| 5 | fbcdn.net | HYBRID-KEX-ONLY |
| 6 | ezviz7.com | UNREACHABLE |
| 7 | gstatic.com | HYBRID-KEX-ONLY |
| 8 | microsoft.com | HYBRID-KEX-ONLY |
| 9 | googleapis.com | UNKNOWN |
| 10 | youtube.com | HYBRID-KEX-ONLY |
| 11 | akamai.net | UNREACHABLE |
| 12 | apple.com | HYBRID-KEX-ONLY |
| 13 | instagram.com | HYBRID-KEX-ONLY |
| 14 | hicloudcam.com | UNREACHABLE |
| 15 | akamaiedge.net | UNREACHABLE |
| 16 | linkedin.com | HYBRID-KEX-ONLY |
| 17 | azure.com | UNREACHABLE |
| 18 | twitter.com | HYBRID-KEX-ONLY |
| 19 | appsflyersdk.com | UNREACHABLE |
| 20 | akadns.net | UNREACHABLE |
| 21 | mail.ru | UNREACHABLE |
| 22 | googlevideo.com | HYBRID-KEX-ONLY |
| 23 | googletagmanager.com | UNREACHABLE |
| 24 | cloudfront.net | UNREACHABLE |
| 25 | office.com | UNREACHABLE |
| 26 | domaincontrol.com | UNREACHABLE |
| 27 | amazon.com | HYBRID-KEX-ONLY |
| 28 | live.com | UNREACHABLE |
| 29 | sharepoint.com | UNREACHABLE |
| 30 | gwfb.net | UNREACHABLE |
| 31 | aaplimg.com | UNREACHABLE |
| 32 | cloud.microsoft | HYBRID-KEX-ONLY |
| 33 | dzen.ru | UNREACHABLE |
| 34 | github.com | HYBRID-KEX-ONLY |
| 35 | gtld-servers.net | UNREACHABLE |
| 36 | trafficmanager.net | UNREACHABLE |
| 37 | wikipedia.org | HYBRID-KEX-ONLY |
| 38 | triplinkintl.com | UNREACHABLE |
| 39 | netflix.com | UNREACHABLE |
| 40 | office.net | UNREACHABLE |
| 41 | apple-dns.net | UNREACHABLE |
| 42 | fastly.net | UNREACHABLE |
| 43 | whatsapp.net | UNREACHABLE |
| 44 | bing.com | HYBRID-KEX-ONLY |
| 45 | centinel-analytica.com | UNREACHABLE |
| 46 | x.com | HYBRID-KEX-ONLY |
| 47 | pv-cdn.net | UNREACHABLE |
| 48 | doubleclick.net | HYBRID-KEX-ONLY |
| 49 | googleusercontent.com | UNREACHABLE |
| 50 | youtu.be | UNREACHABLE |
| 51 | googlesyndication.com | UNREACHABLE |
| 52 | windows.net | UNREACHABLE |
| 53 | pinterest.com | HYBRID-KEX-ONLY |
| 54 | microsoftonline.com | UNREACHABLE |
| 55 | cloudflare.net | UNREACHABLE |
| 56 | zoom.us | UNREACHABLE |
| 57 | icloud.com | HYBRID-KEX-ONLY |
| 58 | skype.com | UNREACHABLE |
| 59 | goo.gl | UNREACHABLE |
| 60 | adobe.com | HYBRID-KEX-ONLY |
| 61 | wordpress.org | HYBRID-KEX-ONLY |
| 62 | w2rt6byl5nf1opmc-a.com | UNREACHABLE |
| 63 | whatsapp.com | UNREACHABLE |
| 64 | tiktok.com | HYBRID-KEX-ONLY |
| 65 | windowsupdate.com | UNREACHABLE |
| 66 | wa.me | UNREACHABLE |
| 67 | digicert.com | UNREACHABLE |
| 68 | gandi.net | UNREACHABLE |
| 69 | gvt1.com | UNREACHABLE |
| 70 | myfritz.net | UNREACHABLE |
| 71 | googledomains.com | UNREACHABLE |
| 72 | yahoo.com | HYBRID-KEX-ONLY |
| 73 | lsrelayaccess.com | UNREACHABLE |
| 74 | a2z.com | UNREACHABLE |
| 75 | edgekey.net | UNREACHABLE |
| 76 | tiktokcdn.com | UNREACHABLE |
| 77 | h264.io | UNREACHABLE |
| 78 | spotify.com | HYBRID-KEX-ONLY |
| 79 | amazonvideo.com | UNREACHABLE |
| 80 | opera.com | HYBRID-KEX-ONLY |
| 81 | b-cdn.net | UNREACHABLE |
| 82 | roblox.com | UNREACHABLE |
| 83 | vimeo.com | HYBRID-KEX-ONLY |
| 84 | aws.dev | UNREACHABLE |
| 85 | epicgames.com | UNREACHABLE |
| 86 | ntp.org | UNREACHABLE |
| 87 | baidu.com | UNREACHABLE |
| 88 | 3gppnetwork.org | UNREACHABLE |
| 89 | qq.com | UNREACHABLE |
| 90 | tiktokv.com | UNREACHABLE |
| 91 | workers.dev | UNREACHABLE |
| 92 | nginx.org | HYBRID-KEX-ONLY |
| 93 | intuit.com | HYBRID-KEX-ONLY |
| 94 | cdninstagram.com | HYBRID-KEX-ONLY |
| 95 | mozilla.org | UNREACHABLE |
| 96 | cdn77.org | UNREACHABLE |
| 97 | f5.com | UNREACHABLE |
| 98 | blogspot.com | UNREACHABLE |
| 99 | t.me | UNREACHABLE |
| 100 | msn.com | UNREACHABLE |

## Reproducing this census

`run.sh` in this directory rebuilds the binary, fetches the list, scans every
host, and regenerates `results.json` (and prints the distribution). It takes
an optional `LIMIT` env var to scan only the first N hosts (used to test it):

```sh
LIMIT=5 ./run.sh
```

A full run takes roughly 15–30 minutes depending on how many hosts time out.
Run it from a normal (unproxied) network for origin-attributable results; see
the proxy caveat above. Raw per-host JSON outputs are kept in a temporary
directory (`$TMPDIR/pq-half-census-raw` by default) so the run can be resumed
without re-scanning hosts that already have a result.

## Files in this directory

- `list.csv` — the Tranco top-100 list actually used (rank,domain)
- `results.json` — machine-readable results, one object per host
- `CENSUS.md` — this report
- `run.sh` — reproducible re-run script
- `findings/` — empty; reserved for SILENT-DOWNGRADE evidence in future runs
