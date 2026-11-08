# Toolchain

A hermetic, reproducible `x86_64-nos-linux-musl` GCC, built inside Docker from the SBOM.

## How it works
- `sbom/toolchain.cdx.json` (CycloneDX) is the only input list: name, version, URL, SHA-256, build order.
- `nos-build fetch` (the host-side Rust driver, this repo's one binary) downloads each URL and refuses any file whose SHA-256 differs.
- `docker/builder.Dockerfile` is the bootstrap host: base pinned by digest, apt pinned to a `snapshot.debian.org` date.
- `nos-build toolchain` (`src/toolchain.rs`) runs each step offline in the builder via `docker exec`: binutils → kernel headers → gcc stage 1 → musl → final gcc (C, C++), then binutils + gcc are **rebuilt with that musl toolchain** (static, `--disable-lto`) so no shipped binary was compiled by the builder's own gcc/glibc. Paths are remapped, timestamps fixed, tar sorted, man/info pages dropped.
- Output: `out/toolchain.tar.zst` plus `toolchain.tar.sha256`, the hash of the *uncompressed* tar (zstd output differs between builder zstd versions, the tar does not).

## Commands
- `nos-build toolchain` — fetch, build, pack.
- `nos-build verify` — compile static C and C++ programs with the result; check no dynamic deps, no builder paths.
- `nos-build repro` — build under two different Debian releases; the tar hashes must match (verified: bookworm and trixie give identical `15cb74b0…`).

## Bump a component
- Edit version, URL and SHA-256 in the SBOM, run `nos-build toolchain` then `nos-build verify`.

## Known limits
- **Hashes are trust-on-first-use.** They were computed from our own downloads; upstream signatures are not verified yet (only `linux` was compared with kernel.org's `sha256sums.asc`, whose signature was not checked either). Tracked in issue #1.
- x86_64 only; no cross-arch.
