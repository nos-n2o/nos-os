# Rust compiler (plan and Phase 0 findings)

Goal: a `rustc`/`cargo` in the build image only (never the runtime image) to build NOS, bootstrapped from source with mrustc. NOS pins `rustc 1.100.1` (`../nos/rust-toolchain.toml`).

## Phase 0: what mrustc can do (checked against its README and tags, not yet built here)
- Highest bootstrappable rustc: **1.90.0** (tag `v0.12.0`, 2026-02-17; "fully bootstrap, binary-equal" per the README). Older: 1.74.0, 1.54.0, 1.39.0, 1.29.0, 1.19.0.
- So the chain is **mrustc 0.12 -> rustc 1.90.0 -> 1.91 -> ... -> 1.100.1**: 10 rustc+LLVM builds after the mrustc one (each rustc N needs N-1 as stage0; no skipping).
- Needs: C++14 compiler, C11 compiler, GNU make, patch, curl (we fetch from the SBOM instead), cmake >= 3.4.3, python3, zlib, pkg-config. New buildenv components: **cmake, python3, ninja, patch, pkg-config**.
- Only **x86_64 linux GNU** is tested. musl is not mentioned. mrustc emits C and its std/libc crates target glibc.

## Consequence for the design
- The existing two-pass pattern applies: **pass A in the Debian builder** (glibc) builds mrustc and the chain to a working `rustc 1.90`; this compiler is a bootstrap-only tool and never ships (same as Debian's gcc in the toolchain stage).
- **Pass B in the `FROM scratch` image** then builds rustc 1.91 .. 1.99 with a `x86_64-unknown-linux-musl` host, each by the previous one, using our musl toolchain; only the final 1.99.0 (`rustc`, `cargo`, musl `rust-std`) is installed in `/opt/rust`. If 1.91 cannot be built for a musl host by a glibc 1.90 stage0, the fallback is to carry the glibc chain to 1.99.0 and rebuild once for musl.
- Open: whether the 1.90-era std builds for musl with the cross-built stage0 (to be answered by the first real build); reproducibility needs remap flags and a rebuild comparison.

## Status
- Phase 1 done: `nos-build` is the only entry point; every artifact hash reproduced (docs/boot.md).
- Phase 2 done (`nos-build rust`, build image only, never the runtime image). What actually happened differs from the Phase 0 plan:
  - mrustc 0.12.0 builds rustc **1.90.0** (glibc, in the Debian bootstrap container `nos-os-rustboot`; ~45 min). Needs `RUSTC_VERSION=1.90.0 MRUSTC_TARGET_VER=1.90 OUTDIR_SUF=-1.90.0 LIBGIT2_SYS_USE_PKG_CONFIG=1`, else it parses 1.90 sources in 1.29 mode.
  - 1.91.1 .. 1.99.0: one `x.py build --stage 1 library compiler/rustc src/tools/cargo` per step (~16 min each), stage0 = the previous stage1 sysroot plus its cargo. Build `library`, not `library/std`: the next step needs `proc_macro` and `test`.
  - **1.100.1 last, hosted on musl**: build=glibc, host=target=`x86_64-unknown-linux-musl`, cc/ar/linker from our toolchain mounted at `/opt/nos-toolchain`, `musl-root` = the sysroot's `usr/` (where our musl installs libc.a), `crt-static=false` (rustc_driver is a dylib), in-tree LLVM libunwind, static libstdc++, `cargo-native-static` (vendored OpenSSL/libgit2 for cargo). Use `x.py install` with `DESTDIR`: `build` leaves rust-std out of the sysroot. ~35 min, two LLVM builds.
  - Output `out/rust.tar.zst` (`opt/rust`), hash of the uncompressed tar in `out/rust.tar.sha256`. `nos-build image` adds it to `nos-os-buildenv` with the musl loader at `/lib/ld-musl-x86_64.so.1` and `cc` -> our gcc.
- musl is built with `CFLAGS=-fPIE`, so its `libc.a` is PIC and Rust's default static-pie output links (checked: `rustc` hello is `DYN (PIE)`). Final-step `rust.tar` on this toolchain: `9d6e88a9`.
- Checked: the final 1.99.0 musl step rebuilt from scratch (source and build tree deleted, same glibc 1.98.0 stage0) gives the identical `rust.tar` hash `6393671d…` (with 1.99.0 as the last version).
- Checked (with 1.99.0 as the last version): the whole chain from mrustc (1.90.0, 1.91.1 .. 1.98.0 glibc, then 1.99.0 musl) built once on a bookworm and once on a trixie bootstrap (`nos-build rust --out out/rb --base debian:trixie-slim --suite trixie`, copy `toolchain.tar.zst` there first) gives the identical `rust.tar` `9d6e88a9…`. About 4 h each.

- Checked (1.100.1): the final musl step built twice from scratch (`musl-src-1.100.1` and `musl/` deleted, same glibc 1.99.0 stage0) gives the identical `rust.tar` `1874e6ed…`.

- Phase 3 done: `nos-build rust-smoke` vendors `smoke/` (an aws-lc-rs crate, lock committed) on the host with `cargo vendor` (the only network step) and builds + runs it in `nos-os-buildenv` with `--network none`. aws-lc-sys builds with the image's gcc, no cmake needed; the SHA-256 of "abc" comes out right.

- Dynamic Rust (the image default: `RUSTFLAGS=-C target-feature=-crt-static -C prefer-dynamic`): binaries link `libstd-<hash>.so` and `libc.so` (musl) dynamically; `crate-type = ["dylib"]` crates become `.so` files. `/etc/ld-musl-x86_64.path` lists the buildenv lib dir and the rustlib dir. `rust-smoke` builds `smoke/shared` (aws-lc-rs and its C code inside one `libshared-*.so`) and a binary that links it, and checks `NEEDED` contains both `libshared` and `libstd`. Cargo 1.100 changed the build directory layout: there is no `target/release/deps` any more (dylibs are in `target/release/` and `build/<pkg>/<hash>/out/`). The `-<hash>` in the names ties every consumer to this exact rustc build: Rust has no stable ABI, so mixing compiler versions or flags between a `.so` and its users is unsupported. For a static-pie binary use `-C target-feature=+crt-static`.

- NOS builds on musl, the way its manifest says (`build.musl`): `nos-build nos [--src ../nos]` vendors the workspace on the host (`cargo vendor`, the only network step) and runs, in `nos-os-buildenv` with `--network none` and the sources read-only:
  - `cargo build --offline --locked --profile release-shared --workspace --exclude nos-nss --exclude nos-e2e --features <tools/ci/shared-features.txt> --bin <each of binaries>`, then `-p nos-pam`.
  - `RUSTFLAGS=-C target-feature=-crt-static -C prefer-dynamic`, `AWS_LC_SYS_STATIC=0` (cmake: libcrypto is its own `.so`, a Rust dylib exports no C symbols), `NOS_BUILD_REV=<git short hash of the source>`.
  - No source or vendor patching. Output in `out/nos/target/release-shared`.
  - `SOURCE_DATE_EPOCH` is the source commit's time (nos bakes it, `daemon/build.rs`).
  - `--dev`: the manifest's `dev.cargo_features` and `dev.binaries` too, output in `out/nos/target-dyn-dev/release-shared` with its own `manifest.json`; prod builds never read it. A manifest that differs from the reviewed copy is a warning there, and the source's is used.
- Shared objects: `libnos_dylib.so` (the common libraries), `libstd-<hash>.so`, `libaws_lc_*_crypto.so` (under `build/`), plus musl. `nos-build disk` and `container` copy the closure of every binary's `NEEDED` into `/lib` (stripped, `.rustc` metadata removed). Stable ABI does not exist: all come from the one build.
- Which binaries, modes, capabilities and ids: `image/nos-manifest.json` (docs/rootfs.md).

## Chain speed
- Most people need not run it: `nos-build pull` loads the published build image, Rust included ([ci.md](ci.md)). A change to `sbom/rust.cdx.json` or `src/rust.rs` needs the chain and a new `nos-build publish`.
- Each version is built once and cached (`out/rust/work/chain/prefix-<v>`); the intermediate steps are a one-time cost.
- The final musl step (~40 min) reruns when the last SBOM version or the toolchain tar hash changes (marker `out/rust/work/musl/built`, written after a successful install). It resumes in `out/rust/work/musl-src-<v>`; delete that directory to force a clean build.
- New compiler version: add its `rustc` entry to `sbom/rust.cdx.json` with the next `nos-os:order`, then `nos-build rust` and `nos-build image`. The former last version becomes one more glibc step.
- The intermediate x.py steps use up to 16 jobs (the 8-job cap is for mrustc only), ninja for LLVM, and ccache (`/build/ccache` in the work dir, `CCACHE_BASEDIR`/`NOHASHDIR` so the per-version source dir still hits) to reuse LLVM objects between versions. Untested on a from-scratch chain: measure before trusting the gain.
- Skipping versions is not safe: rustc N needs stage0 N-1 (or N) because `cfg(bootstrap)` code and feature gates only cover that window.

## Reproducibility
- Compare NOS builds from a clean `out/nos/target`, after `strip -R .rustc` (packaging strips it).
- NOS's build time (`NOS_BUILD_UNIX`, used by `nos-ztpd`) comes from `SOURCE_DATE_EPOCH` since nos#2016: with an older NOS source two builds differ.
