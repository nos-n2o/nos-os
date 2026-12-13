# Toolchain

A hermetic, reproducible `x86_64-nos-linux-musl` GCC, built inside Docker from the SBOM.

## How it works
- `sbom/toolchain.cdx.json` (CycloneDX) is the only input list: name, version, URL, SHA-256, build order.
- `nos-build fetch` (the host-side Rust driver, this repo's one binary) downloads each URL and refuses any file whose SHA-256 differs.
- `docker/builder.Dockerfile` is the bootstrap host: base pinned by digest, apt pinned to a `snapshot.debian.org` date.
- `nos-build toolchain` (`src/toolchain.rs`) runs each step offline in the builder via `docker exec`: binutils → kernel headers → gcc stage 1 → musl → final gcc (C, C++), then binutils + gcc are **rebuilt with that musl toolchain** (static, `--disable-lto`) so no shipped binary was compiled by the builder's own gcc/glibc. Paths are remapped, timestamps fixed, tar sorted, man/info pages dropped.
- Output: `out/toolchain.tar.zst` plus `toolchain.tar.sha256`, the hash of the *uncompressed* tar (zstd output differs between builder zstd versions, the tar does not).

## Hardened defaults
- The shipped gcc (stage 6) defaults to: PIE (`--enable-default-pie`), `-fstack-protector-strong` (`--enable-default-ssp`), `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, and `-z now` at link (RELRO is already ld's default). The last three are `--with-specs`.
- Opt out per flag (`-no-pie`, `-fno-stack-protector`, `-fno-stack-clash-protection`, `-ftrivial-auto-var-init=uninitialized`, `-z lazy`). `-static` still gives a non-PIE static binary; `-static-pie` for PIE.
- Not enabled: `_FORTIFY_SOURCE` (musl has no `*_chk` functions), CET (`-fcf-protection`). `nos-build verify` compiles a plain program and checks PIE, `__stack_chk_fail`, BIND_NOW, GNU_RELRO and the auto-init default.
- Everything built with it changes: rebuild buildenv, kernel, rust and the image to refresh hashes.

## Plugins
- The shipped gcc is built `--enable-plugin` and dynamically linked (cc1 needs only musl's `libc.so`; libstdc++/libgcc are static inside it), so it can `dlopen` plugins. Binutils stay static.
- Anything that runs it needs `/lib/ld-musl-x86_64.so.1` -> the sysroot's `libc.so` (the builder, rustboot and image set it up). Plugin headers ship with `gmp.h`, `mpfr.h` and `mpc.h` copied in (the in-tree libs never install them). `nos-build verify` builds and loads a plugin. libcc1 (gdb) is off.

## Commands
- `nos-build toolchain` — fetch, build, pack.
- `nos-build verify` — compile static C and C++ programs with the result; check no dynamic deps, no builder paths.
- `nos-build repro` — build under two different Debian releases; the tar hashes must match (verified: bookworm and trixie give identical `15cb74b0…`).

## Bump a component
- Edit version, URL and SHA-256 in the SBOM, run `nos-build toolchain` then `nos-build verify`.

## Known limits
- **Upstream signatures are checked** (`src/verify.rs`, issue #1). Every SBOM component carries either `nos-os:sig` (detached signature URL) or `nos-os:sums` (a signed SHA-256 list: kernel.org's `sha256sums.asc` for linux and e2fsprogs; with `nos-os:sig` too, a detached signature of the list, as CMake publishes), plus `nos-os:sig-key`, the primary key fingerprint; or `nos-os:unsigned` with the reason. `nos-build fetch` (and so every build) refuses a tarball without a valid signature by that key, and `nos-build verify-sbom` rechecks all of them.
- The public keys are pinned in `sbom/keys/<fingerprint>.asc` and imported into a throwaway GNUPGHOME: nothing is fetched at build time and no keyring is trusted. A tampered tarball with a matching edited hash fails the signature check.
- The fingerprints were taken once from the GNU keyring, keys.openpgp.org/Ubuntu keyserver and kernel.org WKD (trust on first use of the *key*, reviewable in git). A signer change on upgrade fails `sbom-bump` until the new key is reviewed and added to `sbom/keys/`.
- Unsigned upstream, listed explicitly: perl, jq (only a SHA-256 next to the tarball), isl, musl-fts, musl-obstack, mrustc (no signature published). Their hashes remain trust-on-first-use.
- x86_64 only; no cross-arch.
