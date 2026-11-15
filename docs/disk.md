# Disk image

`nos-build disk [--nos]` (after `nos-build boot`; `--nos` after `nos-build nos --dynamic`) builds `out/disk/nos.img`, a GPT image with three partitions and no initramfs.

## Layout
- `nos-esp` (64 MB FAT32): `EFI/BOOT/BOOTX64.EFI` (GRUB), `bzImage`, `cmdline.cfg`.
- `nos-system`: the root as a **read-only ext4** (no journal), followed by its **dm-verity** hash tree (sha256, 4 KiB blocks, fixed salt, tree stored after the data). File capabilities for the NOS daemons are `security.capability` xattrs inside it (set with `debugfs ea_set`).
- `nos-data` (64 MB ext4, journaled): mounted by init on `/var/lib/nos`, `noexec,nosuid,nodev`. Holds the ssh host key (generated once), NOS `config.yaml` and state. Owned by uid 100 in `--nos` images.
- Partition UUIDs and the filesystem UUIDs are fixed, so the image is reproducible.

## Boot
- `cmdline.cfg` (`$extra`, `$dmarg`) carries `root=/dev/dm-0 ro rootfstype=ext4 rootwait dm-mod.waitfor=PARTUUID=<system>` and `dm-mod.create=<verity table with the root hash>`. The kernel builds the verity device itself (built-in `DM_INIT`), mounts it as `/`, and runs `/sbin/init`.
- Every block read from the root is checked against the hash tree: a modified root partition does not boot (`boot-test` flips one byte to prove it). The root hash is also printed in `out/disk/SHA256SUMS`.
- Writable filesystems (`/run`, `/tmp`, data) are mounted `noexec`, so nothing but the verified root can run code.
- `cmdline.cfg` is **not authenticated yet**: whoever can write the ESP can point the kernel at a different root hash. Closing that (signed GRUB with the config embedded, Secure Boot) is the next step.

## Tools
- `mke2fs`, `debugfs` and `e2fsck` (e2fsprogs, buildenv SBOM). The verity tree is computed by `nos-build` itself (`src/disk.rs`); no cryptsetup.
- Host: `mkfs.fat`, `mtools`, `sgdisk` for the ESP and the GPT.

## Test
- `nos-build boot-test [--nos] --disk`: builds a disk with throwaway credentials, boots it under QEMU/OVMF, checks the mounts (root `ro`, data `noexec`), that a file and the host key persist across a reboot, and that a corrupted root partition is refused.
