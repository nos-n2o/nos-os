# Releases

`nos-build release vX.Y.Z --creds <release keys> [--src <nos URL or checkout>] [--out out]` (`src/release.rs`) builds, tests and writes one release. It stops at the first failure and writes nothing then. It never tags, pushes or publishes: publishing needs the owner's approval.

## Before
1. Bump `image/epoch` and commit, if the release is security-relevant (docs/init.md).
2. Tag `vX.Y.Z` in `nos` and in this repo. Tags need not be signed: the commit hashes are recorded, so a moved tag shows only afterwards.
3. Release keys once: `nos-build keygen --release --creds <dir>` (docs/disk.md).
4. Build the build image (`nos-build all`, `rust`, `image`): `<out>/toolchain.tar.sha256` and `<out>/rust.tar.sha256` must be there, they are recorded.

## Host
- Docker, KVM, QEMU, OVMF, `mtools`, `sgdisk`, `mkpasswd`, `ssh`, `curl`, `gpg`, rustup with the toolchain of the tag's `rust-toolchain.toml` (it must be the rustc of `sbom/rust.cdx.json`).
- Network: the `nos` clone, `cargo vendor`, the e2e helper images.
- The `nos` e2e kernel modules (nos `docs/architecture/e2e-harness.md`); the preflight runs `sudo modprobe`.
- No other nos e2e lab at the same time (the release uses lab slot 0 without the lock).
- The release private keys are on this host while code from the tag runs.
- About 4 to 5 hours.

## Steps
| Step | What |
|---|---|
| preflight | version form, clean tree, `HEAD` tagged, `out/release/vX.Y.Z` absent, release keys, build image, host tools |
| sources | `git clone --depth 1 --branch vX.Y.Z` of nos, rustc check, `verify-sbom` |
| build | NOS prod and dev; kernel and GRUB with throwaway dev keys |
| `boot-test --nos` | on the prod binaries, the ones shipped |
| prod container, `container-test` | it holds no key material: this exact archive is released |
| dev container, e2e | the tag's `e2e-preflight.sh`, then every group of `nos-e2e groups`; a failed group is retried once and `release.json` says so |
| release build | kernel and GRUB with the release keys, `disk --nos --release` |
| signed disk smoke | a copy of the image, Secure Boot enrolled with the release certificate: serial login, configuration, ssh, reboot |
| write | tree and `HEAD` checked again, then `out/release/.vX.Y.Z.partial/` renamed to `out/release/vX.Y.Z/` |

## Output
- `nos-os-vX.Y.Z.img`, `nos-os-vX.Y.Z-container.tar`: prod only.
- `release.json`: both commits, the nos source, rustc, toolchain and rust tar hashes, build image id, epoch, verity root hash, each step and e2e group with its duration.
- `SHA256SUMS`, `SHA256SUMS.sig` (release boot gpg key): `gpg --verify SHA256SUMS.sig SHA256SUMS && sha256sum -c SHA256SUMS`.

## After a failure
- The work dir `${XDG_CACHE_HOME:-~/.cache}/nos-os-release/vX.Y.Z/` is kept (clones, builds, test keys); the log is `<out>/nos-build-release.log`.
- Run the same command again: it starts over. Delete the work dir to reclaim the space.
- A release that exists is never overwritten.
