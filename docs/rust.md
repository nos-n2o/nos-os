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

- NOS builds on musl: `nos-build nos [--src ../nos] [--pkg "a b"]` vendors the NOS workspace on the host (`cargo vendor`, the only network step) and runs `cargo build --release --offline --locked --workspace` (minus `nos-e2e`, `nos-provision`, which are test and provisioning tools) in `nos-os-buildenv` with `--network none`, sources mounted read-only. All 13 binaries (`nos`, `nos-watchdogd`, `nos-bgpd`, ...) link only `libstd-<hash>.so` and `libc.so` dynamically (aws-lc-sys compiles with the image gcc). Output in `out/nos/target/release`.

- **Known broken since cargo 1.100** (layout above): `nos --dynamic` and `disk|boot-test --nos` still read `target-dyn/release/deps`; they are reworked by the rest of issue #14.
- NOS with shared crates: `nos-build nos --dynamic` makes every library crate (external and NOS's own) a `.so` that the daemons share instead of each binary carrying its own copy. Result in `out/nos/target-dyn/release` (`nos-bgpd` 1.9 MB instead of 12 MB; it links 33 shared libraries such as `libtokio`, `librustls`, `libnos_proto`; run with `LD_LIBRARY_PATH=.../deps`). How, all done on host-side copies of the sources (the NOS repo and the vendor tree are never modified):
  - `crate-type = ["dylib"]` is added to the `[lib]` of every library crate (proc-macros excepted); vendored checksums are cleared for those.
  - Crates that may be `no_std` get `extern crate std as __nos_std;` appended: a dylib needs std, and a crate used by several dylibs must itself be a dylib or rustc fails with "only shows up once".
  - aws-lc-sys: a Rust dylib cannot export C symbols (rustc's version script wins over `--export-dynamic-symbol`), so its build script is patched to link the static archive into a real `libaws_lc_*_crypto.so` that the sys crate links dynamically (`NOS_AWS_LC_SHARED=1`). Cargo treats vendored crates as immutable, so the aws-lc-sys cache is dropped before each patched build.
  - Cost: hundreds of `.so` files (about 390 in `deps/`, many are build-time proc-macros) and every consumer must come from the same rustc build and the same dependency graph; the runtime image would need the subset the daemons link.

- NOS in the image: `nos-build disk|boot-test --nos` takes `out/nos/target-dyn/release`, copies the 13 binaries to `/usr/local/bin` and exactly the closure of their `NEEDED` shared objects to `/lib` (stripped, `.rustc` metadata removed: 309 MB of dylibs become 75 MB uncompressed, 17 MB zstd), and builds `init` with `-DNOS`, which adds `nos-watchdogd` to the service table, creates `/run/nos` and sets `RUST_LOG=info`. `boot-test --nos` waits for `nos-configd` to listen and the other daemons to connect to its diff stream. The image without `--nos` is unchanged (same hashes). The watchdog starts as the `nos` user (uid/gid 100, created in the generated `/etc/passwd`/`group`, no supplementary groups, `/var/lib/nos` and `/run/nos` owned by it) and its children get exactly the capabilities of NOS's Dockerfile `setcap` lines (ribd/interfaced NET_ADMIN+NET_RAW, bgpd NET_RAW+NET_BIND_SERVICE, ospfd/ospfv3d/lacpd/lldpd/restd NET_RAW, fdbd NET_ADMIN), stored as `security.capability` xattrs in the ext4 root (`src/disk.rs`). `boot-test --nos` checks uid 100 and the CapEff of watchdog, interfaced and lacpd. Persistent `/var/lib/nos` is not done.

## Next
- `nos` user and file capabilities instead of root, `nos` as login program, persistent `/var/lib/nos`.

## Chain speed
- Each version is built once and cached (`out/rust/work/chain/prefix-<v>`); the intermediate steps are a one-time cost.
- The final musl step (~40 min) reruns when the last SBOM version or the toolchain tar hash changes (marker `out/rust/work/musl/built`, written after a successful install). It resumes in `out/rust/work/musl-src-<v>`; delete that directory to force a clean build.
- New compiler version: add its `rustc` entry to `sbom/rust.cdx.json` with the next `nos-os:order`, then `nos-build rust` and `nos-build image`. The former last version becomes one more glibc step.
- The intermediate x.py steps use up to 16 jobs (the 8-job cap is for mrustc only), ninja for LLVM, and ccache (`/build/ccache` in the work dir, `CCACHE_BASEDIR`/`NOHASHDIR` so the per-version source dir still hits) to reuse LLVM objects between versions. Untested on a from-scratch chain: measure before trusting the gain.
- Skipping versions is not safe: rustc N needs stage0 N-1 (or N) because `cfg(bootstrap)` code and feature gates only cover that window.

## Reproducibility
- `nos --dynamic` binaries are identical between two clean builds (`target-dyn` removed). Rebuilding on top of an incrementally patched `target-dyn` changes the `.llvm.<hash>` local-symbol suffixes, so remove `out/nos/target-dyn` before comparing.
