# nos-os

The operating system image that [NOS](../nos) (a network OS written in Rust) runs on.

A Linux image built from scratch with two goals:

- **Safety**: hardened kernel and userland defaults, least privilege, verifiable and reproducible builds.
- **Minimal code surface**: ship only what NOS needs to run. Everything else is absent, not disabled.

Everything is built from pinned upstream sources listed in SBOMs, inside Docker, offline, and the results are byte-for-byte reproducible.

## Status

| Piece | State |
|---|---|
| musl GCC toolchain (static, relocatable, hardened defaults) | Done; default PIE, strong SSP, stack-clash protection, zeroed locals, `-z now` |
| Kernel build environment (`FROM scratch` image) | Done, reproducible; builds the kernel's host tools offline |
| Linux 6.12 kernel (`bzImage`, EFI stub) | Done: tinyconfig + NOS needs, hardened, no modules |
| GRUB 2.12 (x86_64-efi) | Done: one self-contained `grubx64.efi` |
| Init, OpenSSH, serial login | Done, booted and tested under QEMU/OVMF |
| Prod container image from the same tree as the disk, checked under a documented run contract | Done (`nos-build container`, `container-test`; [docs/container.md](docs/container.md)) |
| Dev image (disk and container): prod plus shell, root ssh, debugging and test tools for the NOS e2e suite | Done (`--dev`; [docs/rootfs.md](docs/rootfs.md)) |
| `nos-build release vX.Y.Z`: build, test (e2e suite included), signed disk, container, checksums | Done ([docs/release.md](docs/release.md)); nothing is tagged or published. Proven end to end against nos 91c9767c |
| Release by GitHub Actions on a `v*` tag: tests without keys, signing in the protected environment `release`, draft release ([docs/release.md](docs/release.md)) | Workflow written, dry run on PRs; the owner's environment, rulesets, keys and tags are not set up |
| Disk image: GPT, dm-verity read-only root, persistent data (mounted by the PARTUUID on the signed cmdline, only from the root's disk), no initramfs | Done ([docs/disk.md](docs/disk.md)) |
| Per-binary signatures: IMA appraisal, `security.ima` on every executable and library, unsigned code refused (`EACCES`) | Done (`boot-test` checks it) |
| Signed boot chain: GRUB enforces a per-creds key on the kernel and `cmdline.cfg` (which holds the root hash) | Done |
| Secure Boot: signed `grubx64.efi` and kernel, key enrolled in OVMF for the test | Done (`boot-test` refuses an unsigned bootloader); enrolling on real hardware is manual |
| NOS users over ssh: Linux-PAM, `pam_nos.so`, `nos-sshd` in a VRF, per-role uids, NOS's `nos-nscd` for musl | Done: no bash, no root ssh; `boot-test --nos` logs in as `admin` over ssh |
| Rust 1.100.1 (rustc, cargo; musl-hosted) in the build image, bootstrapped from source via mrustc | Done (`nos-build rust`, docs/rust.md); not in the runtime image |
| NOS daemons and `nos` shell on the image (musl, shared objects) | Done: generated from NOS's `packaging/manifest.json` (reviewed copy `image/nos-manifest.json`): every daemon, file capabilities, role uids, directories, sysctls, kernel symbols, `/etc/machine-id`; no source patching; [docs/rootfs.md](docs/rootfs.md) |
| Anti-rollback: `nos.epoch=` on the signed cmdline vs `/var/lib/nos/epoch`; lower or missing epoch powers off; file-based, TPM later; [docs/init.md](docs/init.md) | Done (`boot-test` checks it); `image/epoch` bumped by hand, `--release` records it |
| Release builds | Done: `nos-build keygen --release --creds <dir>`, then `kernel\|grub\|boot\|disk --release --creds <dir>` (+ `--nos`): release keys only (`KIND` marker), never created by a build, no dev entry in the tree; [docs/disk.md](docs/disk.md) |
| CI (tests, images against NOS, published build image instead of hours of compiling, reusable dev-image workflow for NOS) | Done ([docs/ci.md](docs/ci.md)); publishing is the owner's, by hand |
| Upstream signature checks | Done: 44 of 50 SBOM components verified against pinned keys (`sbom/keys/`), 6 unsigned upstream and listed (`nos-build verify-sbom`) |

## How it fits together

```
sbom/*.cdx.json  ->  nos-build toolchain      musl GCC + binutils, built twice so no builder binary ships
                 ->  nos-build buildenv       kernel build deps (bash, make, perl, openssl, libelf, cmake, ...)  pass A, in Debian
                 ->  nos-build buildenv-b     same deps rebuilt inside a FROM scratch image               pass B (shipped)
                 ->  nos-build image          nos-os-buildenv: toolchain + pass B, nothing else
                 ->  nos-build boot           kernel + GRUB (signing key embedded), offline in that image
nos source       ->  nos-build nos            the NOS workspace, offline, as its packaging/manifest.json says
                 ->  nos-build disk --nos     GPT image: signed ESP, dm-verity ext4 root (init, sshd, NOS), persistent data
                 ->  nos-build container      the same tree as a container image archive
                 ->  nos-build boot-test      boots the disk under QEMU/OVMF on the host and logs in
```

- **SBOM is the input.** `sbom/toolchain.cdx.json`, `buildenv.cdx.json`, `boot.cdx.json`, `rootfs.cdx.json` (CycloneDX) list every upstream component with version, URL and SHA-256. The build refuses any file whose hash differs, so what is audited is what is built.
- **Two passes.** Debian only bootstraps the first compiler. Pass B rebuilds everything in an image that contains just the new toolchain and pass-A tools, so no distro binary shapes the result.
- **Offline builds.** Sources are fetched and hash-checked first; compiling happens with `--network none`.

## Quick start

Host needs: `docker`, `cargo` (builds the one binary, `nos-build`), `curl`, `zstd`, `tar`. For `boot-test` also: `qemu-system-x86_64`, OVMF, KVM, `mtools`, `sgdisk`, `ssh`, `mkpasswd`, `dosfstools`; for `container-test`: `curl`, `ssh`, the `vrf` module. Output goes to `out/` (override with `--out DIR`).

```
cargo build --release                      # the one binary; it drives the whole workflow (no Makefile, no scripts)
alias nos-build=target/release/nos-build   # or: cargo run --release -- <command>

nos-build pull                             # load the published build image instead of building it (docs/ci.md)
nos-build all                              # toolchain to kernel + GRUB, ~1-2 h of compiling -> out/boot/ (+ SHA256SUMS)
nos-build rust                             # mrustc -> rustc 1.90 -> ... -> 1.100.1 (musl host), ~5 h; out/rust.tar.zst, then `nos-build image`
nos-build nos [--dev] [--src ../nos]       # build the NOS workspace offline with that Rust, as its packaging/manifest.json says
nos-build disk --nos|--dev                 # GPT disk: ESP + dm-verity ext4 root + persistent data (docs/disk.md)
nos-build boot-test --nos|--dev            # boots it in QEMU: prod through `nos`, dev through its root shell
nos-build container [--dev]                # the same tree as a container image (docs/container.md)
nos-build container-test                   # runs the prod container under its documented contract
nos-build release vX.Y.Z --creds <keys>    # build, test and write out/release/vX.Y.Z (docs/release.md), 4-5 h; CI does it on a v* tag
nos-build rust-smoke                       # offline build of an aws-lc-rs crate with that rustc
nos-build kernel-smoke                     # kernel host tools build inside the shipped image
nos-build repro                            # toolchain built twice (bookworm, trixie builders): hashes must match
nos-build sbom-update                      # list newer upstream releases for the SBOM (--apply to apply)
nos-build verify-sbom                      # hash + upstream signature of every SBOM component
nos-build                                  # all commands
```

Output is terse: one line per component (`[3/21] bash 5.2.32 ... ok 42s`); the full build log is in `out/nos-build-<stage>.log` and is shown on failure. `-v` streams it instead.

`out/boot/` then holds `bzImage`, `grubx64.efi`, `config`, `System.map`; `out/disk/nos.img` is the bootable disk, `out/disk-dev/nos.img` the dev one, `out/container/nos-container.tar` the container.

Prod images have no root login and read no credentials: NOS users log in with their NOS password. The dev image takes public keys from `image/authorized_keys` and optionally a password hash (`mkpasswd -m sha-512`) from the gitignored `image/local/root.hash`. Credentials are build inputs and never committed.

## What is in the image

- **Kernel**: tinyconfig plus tracked fragments in `kernel/fragments/`: x86_64, EFI stub, serial console, virtio, the networking NOS uses (VRF, bridge, bonding, VXLAN, tc, TCP-MD5/AO, ...) and hardening incl. GCC plugins RANDSTRUCT_FULL and STACKLEAK (KASLR, stack protector, FORTIFY, hardened usercopy, init-on-alloc and init-on-free, kernel stack offset randomisation, PTI, retpoline, seccomp), **lockdown forced to confidentiality**, Yama, no usermode helpers, panic on oops, Intel/AMD IOMMU on in strict mode. **No modules**, no BPF syscall, kexec, /dev/mem, io_uring, kallsyms, /proc/kcore, VT, efivarfs. The build fails if a requested option does not survive Kconfig or a forbidden one (`kernel/forbidden.txt`) is on. Why each option exists: [docs/kernel.md](docs/kernel.md).
- **GRUB**: UEFI only, one `grubx64.efi` with an explicit minimal module list and its config embedded. No module directory on disk.
- **Init** (`init/init.c`, ~190 lines of C): mounts, optional static IP from the kernel cmdline (`nos.ip=A.B.C.D/N`, absent means no network), a compile-time service table, reaping, power signals, and a table of hardening sysctls written first (a failed write powers off). No config file or dependency graph on purpose. [docs/init.md](docs/init.md)
- **ssh**: OpenSSH `sshd` only, dynamically linked against musl (`/lib/ld-musl-x86_64.so.1`), `libcrypto.so.3`, `libz.so.1` and Linux-PAM (no client, scp or sftp). It runs only as `sshd -i` under `nos-sshd`: NOS users log in with their NOS password and land in `nos`. [docs/rootfs.md](docs/rootfs.md)
- **Serial console**: GRUB, kernel and `nos` itself on `ttyS0` (115200 8N1), as uid `nos` (991); it authenticates through the watchdog (argon2id). First boot seeds `admin`/`admin`: change it.

### Dev image only
- The serial console gives an **unauthenticated root bash** and root can log in over ssh (port 2022). Plus debugging and test tools. It is never released: prod builds refuse every file of the overlay. [docs/rootfs.md](docs/rootfs.md)

## Reproducibility

Same sources give the same bytes, regardless of which Debian release bootstraps the build:

| Artifact | SHA-256 (start) | Checked |
|---|---|---|
| Toolchain tar | `4eba90b0` | hardened defaults + plugin-capable dynamic gcc; bookworm vs trixie identical (`nos-build repro`). Was `f9c72945` |
| Buildenv (pass B) tar | `c9c43766` | published as `buildenv-4077fb45d73683cd`; pass B built twice from the same pass A: identical. Was `6c07a832` (the pass A or builder moved: pass A is not expected to match across builders) |
| Rust `rust.tar` (1.100.1, musl host) | `1874e6ed` | final step built twice from a clean source tree (same glibc 1.99.0 stage0): identical; intermediate steps cached; chain across bootstraps not rechecked. Was `94e193f9` (1.99.0) |
| Disk image `out/disk/nos.img` (`--nos`) | `32311b65` | nos 0707ad57, built twice from a clean `out/nos/target`: identical (NOS's build time is the source commit's, `SOURCE_DATE_EPOCH`). Needs the same `<creds>/local/sign` keys; the IMA and gpg signatures are deterministic, mtools/mkfs.fat get `SOURCE_DATE_EPOCH` and sbsign a fixed signing time |
| Container `nos-container.tar` (prod) | `97d32c86` | same NOS builds: identical. No key material in it |
| `bzImage` / `grubx64.efi` | `a4e5f71d` / `0d83722a` | with the manifest's MPLS, multicast, tc (issue #14) and MACsec symbols; built twice: identical. IMA appraisal, lockdown (confidentiality), Yama, PID_NS only (no other namespaces), IOMMU, no initramfs support; `grubx64.efi` embeds the boot signing public key. `bzImage` depends on the RANDSTRUCT seed (`image/local/randstruct.seed`) and `grubx64.efi` on the signing key (`image/local/sign/`), both generated on first build and secret: comparable only between builds sharing them |

Hashes are of the uncompressed tar/cpio because zstd output differs between zstd versions.

Things that broke reproducibility on the way, now fixed (worth knowing if you add components): perl's Configure stamps the build date into its config; `tar` bakes in whichever compressor it finds at configure time; build-time helper programs must be linked `--static` or they cannot run in the `FROM scratch` pass.

## Security notes

- **Upstream signatures** are checked for 44 of 50 components against keys pinned in `sbom/keys/` (the fingerprints came from keyservers once; see [docs/toolchain.md](docs/toolchain.md)). perl, jq, isl, musl-fts, musl-obstack and mrustc publish none: their hashes stay trust-on-first-use. [Issue #1](https://github.com/nos-n2o/nos-os/issues/1).
- Upstream releases are tracked by Renovate (PRs, never auto-merged): [docs/sbom-updates.md](docs/sbom-updates.md).
- Shipped binaries are musl: `init` is static; NOS and sshd are dynamic against the shared objects in the rootfs `/lib`. Nothing from the Debian bootstrap is in the result.

## Repository layout

```
sbom/        CycloneDX lists of every upstream input (the source of truth); sbom/keys/ the pinned upstream signing keys
src/ vendor/  nos-build: the one Rust binary that drives the whole workflow (recipes in src/recipes.rs; dev tools in src/dev.rs)
docker/      builder (Debian, pinned by digest + apt snapshot) and the FROM scratch image
kernel/      config fragments and the forbidden-option list
boot/        GRUB config embedded in grubx64.efi
init/        PID 1
image/       files that go into the rootfs (passwd, ...; image/dev/ for the dev image only) and credential inputs
docs/        one page per layer: toolchain, buildenv, kernel, boot, init, rootfs, disk, container, release, ci
.claude/     issue-driven agent workflow (/issue); see CLAUDE.md
```

## Roadmap

- NOS users already log in over ssh (PAM + nos-sshd, `docs/rootfs.md`); restrict ssh to chosen NOS users (NOS #1001).
- Installer for the disk image and Secure Boot key enrollment on real hardware (sb.crt as db; today manual).
- Real NIC drivers per target hardware.
- Pin the trixie base image by digest if `nos-build repro` becomes CI.
- First nos release: publish the prod images (until then users build them, [docs/ci.md](docs/ci.md)).

## Documentation

[toolchain](docs/toolchain.md) · [buildenv](docs/buildenv.md) · [kernel](docs/kernel.md) · [SBOM updates](docs/sbom-updates.md) · [boot](docs/boot.md) · [init](docs/init.md) · [rootfs and ssh](docs/rootfs.md) · [disk](docs/disk.md) · [container](docs/container.md) · [release](docs/release.md) · [rust](docs/rust.md) · [CI](docs/ci.md)

Work is issue-driven: the `/issue` Claude Code command plans and implements labelled GitHub issues (`.claude/`).
