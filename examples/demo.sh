#!/bin/sh
# pq-half demo: build, scan cloudflare.com, verify the shipped proof
# bundle, run the ground-truth lab. Every line below prints real
# output. Nothing here is staged. Needs Go 1.27 or later.
set -e
cd "$(dirname "$0")/.."

go build -o pq-half ./cmd/pq-half
./pq-half scan cloudflare.com --proof-bundle ./bundle-cloudflare
./pq-half verify examples/proof-bundle-cloudflare
./pq-half lab
