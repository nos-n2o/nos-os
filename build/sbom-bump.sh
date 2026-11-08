#!/usr/bin/env bash
# Move one SBOM component to a new version: version, purl, bom-ref and URL are rewritten, the SHA-256 is recomputed from the download.
# Idempotent (Renovate may already have touched the version field). Usage: build/sbom-bump.sh <name> <new-version>
# ponytail: hash is trust-on-first-use like the rest (issue #1); verify upstream signatures here once that lands.
set -euo pipefail
name=$1 new=$2
for f in sbom/*.cdx.json; do jq -e --arg n "$name" '.components[]|select(.name==$n)' "$f" >/dev/null && break; f=; done
[[ $f ]] || { echo "no component $name in sbom/" >&2; exit 1; }
old=$(jq -r --arg n "$name" '.components[]|select(.name==$n)|.purl|split("@")[-1]' "$f")
url=$(jq -r --arg n "$name" '.components[]|select(.name==$n)|.externalReferences[]|select(.type=="distribution").url' "$f")
url=${url//$old/$new}
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp" "$url"
sum=$(sha256sum "$tmp" | cut -d' ' -f1)
jq --arg n "$name" --arg o "$old" --arg v "$new" --arg u "$url" --arg h "$sum" \
  'def r: split($o) | join($v);
   (.components[] | select(.name==$n)) |= (.version=$v | .purl|=r | ."bom-ref"|=r
     | (.externalReferences[]|select(.type=="distribution")|.url)=$u | (.hashes[]|select(.alg=="SHA-256")|.content)=$h)' \
  "$f" > "$f.new" && mv "$f.new" "$f"
echo "$name $old -> $new  sha256 $sum"
