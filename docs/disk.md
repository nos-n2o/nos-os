# Disk image

`nos-build disk [--nos]` (after `nos-build boot`; `--nos` after `nos-build nos --dynamic`) builds `out/disk/nos.img`, a GPT image with three partitions and no initramfs (the kernel has no `BLK_DEV_INITRD`).

## Layout
- `nos-esp` (64 MB FAT32): `EFI/BOOT/BOOTX64.EFI` (GRUB), `bzImage`, `cmdline.cfg`.
- `nos-system`: the root as a **read-only ext4** (no journal), followed by its **dm-verity** hash tree (sha256, 4 KiB blocks, fixed salt, tree stored after the data). File capabilities for the NOS daemons are `security.capability` xattrs inside it (set with `debugfs ea_set`).
- `nos-data` (64 MB ext4, journaled): mounted by init on `/var/lib/nos`, `noexec,nosuid,nodev`. Holds the ssh host key (generated once), NOS `config.yaml` and state. Owned by uid 100 in `--nos` images.
- Partition UUIDs and the filesystem UUIDs are fixed, so the image is reproducible.

## Boot
- `cmdline.cfg` (`$extra`, `$dmarg`) carries `root=/dev/dm-0 ro rootfstype=ext4 rootwait dm-mod.waitfor=PARTUUID=<system>` and `dm-mod.create=<verity table with the root hash>`. The kernel builds the verity device itself (built-in `DM_INIT`), mounts it as `/`, and runs `/sbin/init`.
- Every block read from the root is checked against the hash tree: a modified root partition does not boot (`boot-test` flips one byte to prove it). The root hash is also printed in `out/disk/SHA256SUMS`.
- Writable filesystems (`/run`, `/tmp`, data) are mounted `noexec`, so nothing but the verified root can run code.
- `cmdline.cfg` (the root hash) and `bzImage` are signed (`<file>.sig`, RSA-3072 gpg key in `<creds>/local/sign/`, generated on first use, never in git or the image); `grubx64.efi` embeds the public key and sets `check_signatures=enforce`, so GRUB refuses to boot a kernel or command line that was changed after signing. Chain: signature -> root hash -> every byte of every executable and library.
- Every executable and shared object also carries its own signature (`security.ima` xattr, RSA-3072/sha256, `nos-build disk` writes it with debugfs). The kernel has IMA appraisal built in with only the per-creds CA cert as trusted key (`SYSTEM_TRUSTED_KEYS`, a throwaway CA signs the signing cert, then its key is deleted); `ima_appraise=enforce` is on the signed cmdline and init loads the policy `appraise func=BPRM_CHECK|MMAP_CHECK appraise_type=imasig` before starting anything (and powers off if it cannot). Anything unsigned that is executed or mapped executable gets `EACCES`: with a file replaced, a new binary, a library swapped. `boot-test` builds a disk with one binary unsigned and checks it is refused. Not covered: scripts read by an interpreter (no shell/interpreter in NOS images), and `init` itself (exec'd by the kernel before the policy exists; it is covered by verity).
- Keys: `<creds>/local/sign/` holds the gpg boot key and `ima.key` (private, gitignored, never mounted in a container; only `pub/` is). `--rekey` on `kernel|grub|boot|all|disk` deletes it and makes new ones; the kernel (cert), GRUB (gpg key) and disk must all be rebuilt together.
- Ceiling: the ESP's `grubx64.efi` is not authenticated without Secure Boot (next step: sign it and enroll the key), and a serial-console user at the GRUB prompt could unset enforcement.

## Tools
- `mke2fs`, `debugfs` and `e2fsck` (e2fsprogs, buildenv SBOM). The verity tree is computed by `nos-build` itself (`src/disk.rs`); no cryptsetup.
- Host: `mkfs.fat`, `mtools`, `sgdisk` for the ESP and the GPT.

## Test
- `nos-build boot-test [--nos]`: builds a disk with throwaway ssh credentials (and the real boot signing key), boots it under QEMU/OVMF, checks the mounts (root `ro`, data `noexec`), that a file and the host key persist across a reboot, that GRUB refuses an edited `cmdline.cfg` with a stale signature, and that a corrupted root partition is refused.
