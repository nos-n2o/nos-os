# Rust compiler (plan and Phase 0 findings)

Goal: a `rustc`/`cargo` in the build image only (never the runtime image) to build NOS, bootstrapped from source with mrustc. NOS pins `rustc 1.99.0` (`../nos/rust-toolchain.toml`).

## Phase 0: what mrustc can do (checked against its README and tags, not yet built here)
- Highest bootstrappable rustc: **1.90.0** (tag `v0.12.0`, 2026-02-17; "fully bootstrap, binary-equal" per the README). Older: 1.74.0, 1.54.0, 1.39.0, 1.29.0, 1.19.0.
- So the chain is **mrustc 0.12 -> rustc 1.90.0 -> 1.91 -> ... -> 1.99.0**: 9 rustc+LLVM builds after the mrustc one (each rustc N needs N-1 as stage0; no skipping).
- Needs: C++14 compiler, C11 compiler, GNU make, patch, curl (we fetch from the SBOM instead), cmake >= 3.4.3, python3, zlib, pkg-config. New buildenv components: **cmake, python3, ninja, patch, pkg-config**.
- Only **x86_64 linux GNU** is tested. musl is not mentioned. mrustc emits C and its std/libc crates target glibc.

## Consequence for the design
- The existing two-pass pattern applies: **pass A in the Debian builder** (glibc) builds mrustc and the chain to a working `rustc 1.90`; this compiler is a bootstrap-only tool and never ships (same as Debian's gcc in the toolchain stage).
- **Pass B in the `FROM scratch` image** then builds rustc 1.91 .. 1.99 with a `x86_64-unknown-linux-musl` host, each by the previous one, using our musl toolchain; only the final 1.99.0 (`rustc`, `cargo`, musl `rust-std`) is installed in `/opt/rust`. If 1.91 cannot be built for a musl host by a glibc 1.90 stage0, the fallback is to carry the glibc chain to 1.99.0 and rebuild once for musl.
- Open: whether the 1.90-era std builds for musl with the cross-built stage0 (to be answered by the first real build); reproducibility needs remap flags and a rebuild comparison.

## Status
- Phase 1 is done: `nos-build` (repo root, `cargo build --release`) is the only entry point; no Makefile and no build scripts. Every artifact hash was reproduced (docs/boot.md).

## Next
- `sbom/rust.cdx.json` and a `nos-build rust` command (the mrustc chain), then the aws-lc-rs smoke build.
