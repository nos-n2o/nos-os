#!/usr/bin/env bash
# Download every SBOM component into $2 (default: cache/), refusing any whose SHA-256 differs.
# Usage: build/fetch.sh [sbom.json] [cache-dir]
set -euo pipefail
sbom=${1:-sbom/toolchain.cdx.json}; dir=${2:-cache}
mkdir -p "$dir"
jq -r '.components[] | [.hashes[] | select(.alg=="SHA-256") | .content][0] as $h
  | [.externalReferences[] | select(.type=="distribution") | .url][0] as $u | "\($h) \($u)"' "$sbom" |
while read -r sum url; do
  f=$dir/${url##*/}
  [[ -f $f ]] || curl -fsSL --retry 3 -o "$f.part" "$url" && { [[ ! -f $f.part ]] || mv "$f.part" "$f"; }
  echo "$sum  $f" | sha256sum -c --quiet - || { echo "HASH MISMATCH: $f" >&2; rm -f "$f"; exit 1; }
  echo "ok $f"
done
