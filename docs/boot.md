# Boot artifacts

`nos-build boot` (after `toolchain`, `buildenv`, `buildenv-b` and `image`) writes `out/<OUT>/boot/`: `bzImage`, `System.map`, `config`, `grubx64.efi`, `SHA256SUMS`.

## GRUB
- GRUB 2.12 for `x86_64-efi` only (`sbom/boot.cdx.json`), built by `nos-build grub`. One self-contained `grubx64.efi`: `grub-mkimage` with an explicit module list (`part_gpt fat normal linux boot configfile echo test search search_fs_file serial terminal memdisk tar`) and `boot/grub.cfg` embedded in a memdisk. No `/boot/grub` module directory ships.
- `boot/grub.cfg`: serial console, no timeout, finds `/bzImage` on the ESP, boots it with `console=ttyS0,115200n8 panic=-1` plus `$extra` from an optional `/cmdline.cfg` on the ESP (used by the boot test for `nos.ip=`; `disk` puts `nos.data=` and the anti-rollback `nos.epoch=` there, see `docs/init.md`). It sets `check_signatures=enforce`: `cmdline.cfg` and `bzImage` need a detached `.sig` from the key embedded in `grubx64.efi` (`--pubkey`; modules `pgp gcry_rsa gcry_sha256`). The key is RSA-3072 made by the host's gpg on first use under `<creds>/local/sign/` (gitignored; keep it out of images and git), signing time fixed so signatures reproduce. With Secure Boot the firmware authenticates `grubx64.efi` (and the kernel); see `docs/disk.md`. Built with `grub-mkimage --disable-shim-lock` (no shim here). After `boot` GRUB halts instead of falling to a prompt.
- The memdisk tar is built with fixed metadata (grub-mkstandalone would use current mtimes).
- Build notes: `configure` demands Python but only `gentpl.py` uses it, so `PYTHON=true` (a makefile regeneration would fail loudly); `grub-core/extra_deps.lst` (normally written by upstream autogen) is created by hand; build-time helpers need `BUILD_LDFLAGS=--static`.
- Key kinds: `<creds>/local/sign/KIND` marks the keys `dev` (default, made on first use) or `release` (`nos-build keygen --release`, used only with `--release`); see the Release builds section of `docs/disk.md`.

## Checked
- `bzImage` and `grubx64.efi` are PE32+ x86_64 EFI applications with no builder paths. They are byte-identical across rebuilds and across the bookworm and trixie buildenv chains.

## Current hashes (sha256, first 16 hex)
| File | Hash |
|---|---|
| `bzImage` | `2ee0e0c35bbbc42b` |
| `System.map` | `254e184c7aa683d3` |
| `config` | `59314c70c499f787` |
| `grubx64.efi` | `0d83722a2a525037` |

- Rebuilt twice: kernel files identical (the kernel hashes include the lockdown/Yama/IOMMU config of issue #2). Cross-chain (bookworm vs trixie) equality was checked for the initramfs on this config, and for the kernel and GRUB on the config before the userspace options were added; the toolchain and buildenv inputs are identical across chains, so the same result is expected.

## Booted
- `nos-build boot-test --nos|--dev` builds the disk image with throwaway credentials and boots it under OVMF in QEMU (see `docs/disk.md`): GRUB signature check, kernel, init, serial login, ssh, persistence, tamper refusal.

## Not done yet
- No installer for the disk image; Secure Boot keys are enrolled only in the QEMU test.
- The GRUB tarball is verified against the GNU maintainer key pinned in `sbom/keys/` (docs/toolchain.md).
