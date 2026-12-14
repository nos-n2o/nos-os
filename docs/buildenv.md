# Kernel build environment (`nos-os-buildenv`)

Everything the Linux kernel's build needs on the host side, built from source with the [musl toolchain](toolchain.md), shipped as a `FROM scratch` Docker image: no distro, no package manager.

## Contents
- Source of truth: `sbom/buildenv.cdx.json` (CycloneDX; name, version, URL, SHA-256, order).
- Shell and core tools: bash, coreutils, sed, grep, gawk, findutils, diffutils, tar, gzip, bzip2, xz, zstd, make, m4, jq.
- Kernel-specific: bison, flex, bc (Gavin Howard's, GNU bc needs `ed`), perl, openssl (libcrypto), libelf (from elfutils, with zlib folded into `libelf.a`).
- NOS-specific: cmake (NOS's aws-lc-sys builds libcrypto as a shared object with it, `AWS_LC_SYS_STATIC=0`); bundled libraries, no TLS.
- Shims libelf needs on musl: argp-standalone, musl-fts, musl-obstack.
- Deliberately absent (add when a kernel config needs it): kmod, pahole/BTF, cpio, python, ninja, rsync, ncurses, GCC plugins, readline in bash.

## How it is built
- **Pass A** (`nos-build buildenv`): runs in the Debian builder, compiled by the toolchain. Debian shell/coreutils drive configure.
- **Pass B** (`nos-build buildenv-b`): rebuilds everything inside a `FROM scratch` image (toolchain + pass A at `/opt/nos-bootstrap`), so no distro tool shapes the shipped bytes.
- `nos-build image`: stages toolchain + pass-B buildenv into `nos-os-buildenv`.
- `nos-build kernel-smoke`: inside that image, offline, builds the kernel's host tools (`defconfig`, kconfig, objtool, sign-file). This is not a kernel build.

## Commands
- Not working on the toolchain, buildenv or Rust: `nos-build pull` loads the published image ([ci.md](ci.md)); skip the rest.
- `nos-build toolchain --out out/a`, then `buildenv`, `buildenv-b` and `image` (each with `--out out/a`), then `kernel-smoke`.
- Dev loop: `nos-build buildenv --out out/a --only "perl elfutils"` rebuilds just those on top of the existing tarball.

## Add or bump a component
- Add/edit its entry in the SBOM (version, URL, SHA-256, order); edit `src/recipes.rs` only if the default `./configure && make && make install` needs flags (`flags()`) or a custom build.
- Watch for builder detection leaking into binaries (`tar` baked in `lbzip2`; perl records host and date). Pin it in the recipe.

## Reproducibility
- Pass B `buildenv.tar` sha256 is `828053e5…` for: two runs on the same pass A, and a run from a pass A built on Debian trixie instead of bookworm.
- Pass A itself is not expected to match across builders (Debian tools drive it); only pass B ships.
- Found and fixed on the way: perl's Configure stamps `date` into `Config.pm`/`config.h` (shimmed in the perl recipe in `recipes.rs`), tar baked in the builder's `lbzip2`.

## Known limits
- Upstream signatures are checked as for the toolchain (docs/toolchain.md); perl and jq are unsigned upstream.
- Build helpers that run during the build (bc's `strgen`) must be linked statically; pass `--static` through their host flags.
