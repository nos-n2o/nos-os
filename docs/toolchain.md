# Toolchain

A hermetic, reproducible `x86_64-nos-linux-musl` GCC, built inside Docker from the SBOM.

## How it works
- `sbom/toolchain.cdx.json` (CycloneDX) is the only input list: name, version, URL, SHA-256, build order.
- `build/fetch.sh` downloads each URL and refuses any file whose SHA-256 differs.
- `docker/builder.Dockerfile` is the bootstrap host: base pinned by digest, apt pinned to a `snapshot.debian.org` date.
- `build/toolchain.sh` runs offline in the builder: binutils → kernel headers → gcc stage 1 → musl → final gcc (C, C++). Host tools link statically, paths are remapped, timestamps fixed, tar sorted.
- Output: `out/toolchain.tar.zst` + `.sha256`.

## Commands
- `make toolchain` — fetch, build, pack.
- `make verify` — compile static C and C++ programs with the result; check no dynamic deps, no builder paths.
- `make repro` — build under two different Debian releases; the tarball hashes must match.

## Bump a component
- Edit version, URL and SHA-256 in the SBOM, run `make toolchain verify`.

## Known limits
- **Hashes are trust-on-first-use.** They were computed from our own downloads; upstream signatures are not verified yet (only `linux` was compared with kernel.org's `sha256sums.asc`, whose signature was not checked either). Tracked in issue #1.
- x86_64 only; no cross-arch.
