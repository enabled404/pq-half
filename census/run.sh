#!/bin/bash
# pq-half census re-run: rebuilds the binary, fetches the Tranco top 100,
# scans every host, regenerates results.json, prints the distribution.
#
# Usage:
#   ./run.sh            # full top-100 census (takes ~15-30 min)
#   LIMIT=5 ./run.sh    # scan only the first 5 hosts (smoke test)
#
# Env:
#   LIMIT       max hosts to scan (default: all 100)
#   TIMEOUT     per-host scan timeout, passed to pq-half (default: 10s)
#   RAW_DIR     where raw per-host JSON is kept (default: $TMPDIR/pq-half-census-raw)
#               Existing raw outputs are reused, so a run can be resumed.
#   LIST_URL    Tranco list URL (default: top-1m zip; first 100 rows used)
#
# Run from a normal (unproxied) network for origin-attributable results:
# a TLS-intercepting egress proxy re-issues certificates and terminates the
# client-facing handshake, so server-auth/signing verdicts and negotiated
# groups then describe the proxy, not the origin. See CENSUS.md.
set -u
cd "$(dirname "$0")"
REPO="$(cd .. && pwd)"
CENSUS_DIR="$PWD"
LIMIT="${LIMIT:-100}"
TIMEOUT="${TIMEOUT:-10s}"
RAW_DIR="${RAW_DIR:-${TMPDIR:-/tmp}/pq-half-census-raw}"
LIST_URL="${LIST_URL:-https://tranco-list.eu/top-1m.csv.zip}"
BIN=/tmp/pq-half

export PATH="/usr/local/go/bin:$PATH"

echo "== building pq-half =="
go version || { echo "Go not found at /usr/local/go/bin; install Go 1.27.x first"; exit 1; }
(cd "$REPO" && go build -o "$BIN" ./cmd/pq-half) || exit 1
"$BIN" --help >/dev/null 2>&1 || true

echo "== fetching Tranco list =="
TMPZIP="$(mktemp /tmp/tranco-1m.XXXXXX.zip)"
curl -sSL -m 120 -o "$TMPZIP" "$LIST_URL" || { echo "failed to download $LIST_URL"; exit 1; }
unzip -p "$TMPZIP" | head -100 > "$CENSUS_DIR/list.csv"
rm -f "$TMPZIP"
wc -l < "$CENSUS_DIR/list.csv"

mkdir -p "$RAW_DIR"
echo "== scanning (timeout $TIMEOUT, LIMIT=$LIMIT) =="
n=0
while IFS=, read -r rank host; do
  host="$(echo "$host" | tr -d '\r' | xargs)"
  [ -z "$host" ] && continue
  n=$((n + 1))
  [ "$n" -gt "$LIMIT" ] && break
  out="$RAW_DIR/$host.json"
  if [ -f "$out" ]; then echo "skip $host (have result)"; continue; fi
  echo "== $rank $host"
  "$BIN" scan "$host" --json --timeout "$TIMEOUT" > "$out.raw" 2> "$out.err"
  rc=$?
  if [ $rc -eq 0 ] || [ $rc -eq 2 ]; then
    mv "$out.raw" "$out"
  else
    # one retry on transport failure
    sleep 2
    "$BIN" scan "$host" --json --timeout "$TIMEOUT" > "$out.raw" 2> "$out.err2"
    rc2=$?
    if [ $rc2 -eq 0 ] || [ $rc2 -eq 2 ]; then mv "$out.raw" "$out"; else mv "$out.raw" "$out.fail"; fi
  fi
done < "$CENSUS_DIR/list.csv"

echo "== building results.json =="
python3 - "$RAW_DIR" "$CENSUS_DIR/list.csv" "$CENSUS_DIR/results.json" <<'PYEOF'
import json, os, sys, collections
RAW, LIST, OUT = sys.argv[1], sys.argv[2], sys.argv[3]

def failure_summary(d):
    outs = [(p['id'], p.get('outcome')) for p in d.get('tls_probes', [])]
    n_neg = sum(1 for _, o in outs if o == 'negotiated')
    n_to = sum(1 for _, o in outs if o == 'timeout')
    n_te = sum(1 for _, o in outs if o == 'transport-error')
    if n_neg:
        return f"{n_neg} probe(s) negotiated; {n_to} timed out; {n_te} transport-error; no overall grade determinable"
    if n_to == len(outs):
        return "all 5 probes timed out; no probe produced a result"
    if n_te == len(outs):
        return "all 5 probes transport-error; no probe produced a result"
    return f"{n_to} probe(s) timed out; {n_te} transport-error; no probe produced a result"

rows = [l.strip().split(',') for l in open(LIST) if l.strip()]
results = []
for rank_s, host in rows:
    rank = int(rank_s)
    p = os.path.join(RAW, host + '.json')
    if not os.path.exists(p):
        results.append({"host": host, "rank": rank, "grade": "UNREACHABLE",
                        "roles": {}, "fingerprint": None,
                        "error": "no scan output file (scan never ran)"})
        continue
    d = json.load(open(p))
    roles = {r['role']: r['verdict'] for r in d.get('role_verdicts', [])}
    fp = d.get('fingerprint')
    grade = d.get('overall_grade')
    if grade and grade != 'UNKNOWN':
        results.append({"host": host, "rank": rank, "grade": grade,
                        "roles": roles, "fingerprint": fp, "error": None})
    else:
        n_neg = sum(1 for pr in d.get('tls_probes', []) if pr.get('outcome') == 'negotiated')
        if n_neg:
            results.append({"host": host, "rank": rank, "grade": "UNKNOWN",
                            "roles": roles, "fingerprint": fp,
                            "error": failure_summary(d)})
        else:
            results.append({"host": host, "rank": rank, "grade": "UNREACHABLE",
                            "roles": roles, "fingerprint": fp,
                            "error": failure_summary(d)})

results.sort(key=lambda r: r['rank'])
with open(OUT, 'w') as f:
    json.dump(results, f, indent=2)
    f.write('\n')
dist = collections.Counter(r['grade'] for r in results)
print("wrote", OUT, "n =", len(results))
for k, v in sorted(dist.items(), key=lambda kv: -kv[1]):
    print(f"  {k}: {v} ({100.0*v/len(results):.0f}%)")
PYEOF
echo "== done =="
