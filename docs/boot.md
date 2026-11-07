# Boot artifacts

`make kernel grub boot` (after `make toolchain buildenv buildenv-b image`) writes `out/<OUT>/boot/`: `bzImage`, `System.map`, `config`, `grubx64.efi`, `SHA256SUMS`.

## GRUB
- GRUB 2.12 for `x86_64-efi` only (`sbom/boot.cdx.json`), built by `build/grub.sh`. One self-contained `grubx64.efi`: `grub-mkimage` with an explicit module list (`part_gpt fat normal linux boot configfile echo test search search_fs_file serial terminal memdisk tar`) and `boot/grub.cfg` embedded in a memdisk. No `/boot/grub` module directory ships.
- `boot/grub.cfg`: serial console, no timeout, finds `/bzImage` on the ESP, boots it with `console=ttyS0,115200n8 panic=-1`.
- The memdisk tar is built with fixed metadata (grub-mkstandalone would use current mtimes).
- Build notes: `configure` demands Python but only `gentpl.py` uses it, so `PYTHON=true` (a makefile regeneration would fail loudly); `grub-core/extra_deps.lst` (normally written by upstream autogen) is created by hand; build-time helpers need `BUILD_LDFLAGS=--static`.

## Checked
- `bzImage` and `grubx64.efi` are PE32+ x86_64 EFI applications with no builder paths. All four artifacts are byte-identical across rebuilds and across the bookworm and trixie buildenv chains.

## Not done yet
- No disk image, no ESP layout, no QEMU/OVMF boot test, no Secure Boot signing, so `grubx64.efi` + `bzImage` have not been booted. That is the next step.
- Hashes of the GRUB tarball are trust-on-first-use (issue #1).
