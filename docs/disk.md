# Disk image

`nos-build disk [--nos]` (after `nos-build boot`; `--nos` after `nos-build nos --dynamic`) builds `out/disk/nos.img`, a GPT image with three partitions and no initramfs (the kernel has no `BLK_DEV_INITRD`).

## Layout
- `nos-esp` (64 MB FAT32): `EFI/BOOT/BOOTX64.EFI` (GRUB), `bzImage`, `cmdline.cfg`.
- `nos-system`: the root as a **read-only ext4** (no journal), followed by its **dm-verity** hash tree (sha256, 4 KiB blocks, fixed salt, tree stored after the data). File capabilities for the NOS daemons are `security.capability` xattrs inside it (set with `debugfs ea_set`).
- `nos-data` (64 MB ext4, journaled): mounted by init on `/var/lib/nos`, `noexec,nosuid,nodev`. Holds the ssh host key (generated once), NOS `config.yaml` and state. Owned by uid 100 in `--nos` images.
- Which partition init mounts: the one whose PARTUUID is `nos.data=PARTUUID=<uuid>` on the kernel command line (`cmdline.cfg`, signed by GRUB's enforced gpg key, like the root hash). Init reads the GPT of the disk under the verity root (dm-0's slave in sysfs), so a partition on any other disk is never considered, and the GPT name `nos-data` is never looked at.
- No such partition (no `nos.data=`, UUID not in the root disk's GPT, mount fails): nothing is mounted, init logs `no data partition ...`, `/var/lib/nos` stays on the read-only root, so the writes that need it (ssh host key, NOS config) fail visibly. No tmpfs fallback.
- Partition UUIDs and the filesystem UUIDs are fixed, so the image is reproducible.

## Boot
- `cmdline.cfg` (`$extra`, `$dmarg`) carries `root=/dev/dm-0 ro rootfstype=ext4 rootwait dm-mod.waitfor=PARTUUID=<system>` and `dm-mod.create=<verity table with the root hash>`. The kernel builds the verity device itself (built-in `DM_INIT`), mounts it as `/`, and runs `/sbin/init`.
- Every block read from the root is checked against the hash tree: a modified root partition does not boot (`boot-test` flips one byte to prove it). The root hash is also printed in `out/disk/SHA256SUMS`.
- Writable filesystems (`/run`, `/tmp`, data) are mounted `noexec`, so nothing but the verified root can run code.
- `cmdline.cfg` (the root hash) and `bzImage` are signed (`<file>.sig`, RSA-3072 gpg key in `<creds>/local/sign/`, generated on first use, never in git or the image); `grubx64.efi` embeds the public key and sets `check_signatures=enforce`, so GRUB refuses to boot a kernel or command line that was changed after signing. Chain: signature -> root hash -> every byte of every executable and library.
- Every executable and shared object also carries its own signature (`security.ima` xattr, RSA-3072/sha256, `nos-build disk` writes it with debugfs). The kernel has IMA appraisal built in with only the per-creds CA cert as trusted key (`SYSTEM_TRUSTED_KEYS`, a throwaway CA signs the signing cert, then its key is deleted); `ima_appraise=enforce` is on the signed cmdline and init loads the policy `appraise func=BPRM_CHECK|MMAP_CHECK appraise_type=imasig` before starting anything (and powers off if it cannot). Anything unsigned that is executed or mapped executable gets `EACCES`: with a file replaced, a new binary, a library swapped. `boot-test` builds a disk with one binary unsigned and checks it is refused. Not covered: scripts read by an interpreter (no shell/interpreter in NOS images), and `init` itself (exec'd by the kernel before the policy exists; it is covered by verity).
- Keys: `<creds>/local/sign/` holds the gpg boot key and `ima.key` (private, gitignored, never mounted in a container; only `pub/` is). `--rekey` on `kernel|grub|boot|all|disk` deletes it and makes new ones; the kernel (cert), GRUB (gpg key) and disk must all be rebuilt together.
- Secure Boot: `grubx64.efi` and `bzImage` on the ESP are Authenticode-signed (sbsign, in the throwaway `docker/sbtools.Dockerfile` container; host needs only docker) with a self-signed cert `<creds>/local/sign/sb/sb.crt`, which is meant to be enrolled as PK, KEK and db. GRUB 2.12 starts the kernel stub with `LoadImage`, so the firmware checks the kernel too; GRUB is built without shim (`grub-mkimage --disable-shim-lock`) and with Secure Boot on it runs in lockdown (its pgp enforcement cannot be turned off). `cmdline.cfg` is not a PE file, so its check is the gpg one. `boot-test` enrolls the cert into a copy of OVMF's variable store (`virt-fw-vars`, same container) and also checks that the unsigned `grubx64.efi` is refused by the firmware. Signing time is fixed (`faketime`), so the disk image is reproducible.
- Real hardware: enroll `sb.crt` in the platform's db (or take it into setup mode and set PK) yourself; nothing here installs it. Until then the image only boots with Secure Boot off or on firmware with these keys.

## Release builds
- Two key kinds under `<creds>/local/sign/`, told apart by the host-only marker file `KIND` (`dev` or `release`; never mounted, never in an image, so artifact hashes do not change). A missing marker means `dev`; a plain build still generates dev keys on first use.
- A dev build refuses a `release` dir and a `--release` build refuses a `dev` dir, so release keys never sign a bring-up image.
- Make release keys once: `nos-build keygen --release --creds <dir>` (boot gpg key, IMA key and CA, Secure Boot cert, RANDSTRUCT seed; refuses an existing dir, never overwrites). Keep `<dir>` offline or on an HSM-backed host; whoever holds it can sign images. The release RANDSTRUCT layout differs from dev because the seed is per creds dir.
- Build with `nos-build kernel|grub|boot|disk --release --creds <dir>` (`disk` also needs `--nos`). `--release` builds never create keys or the seed: anything missing fails the build.
- `--release` refuses: no `--creds` or the default `image/`, `--rekey`, `all` (it builds a bring-up disk), `boot-test` (needs the private keys online; keeps using dev keys), and `disk` without `--nos`.
- Anti-rollback epoch: `nos-build disk` writes `nos.epoch=<image/epoch>` to the signed `cmdline.cfg` (a constant, so the image stays reproducible); init refuses a lower one than it stored (`docs/init.md`). Bump the committed `image/epoch` by hand for each security release.
- `--release` also uses `<creds>/local/epoch`, the last epoch released with these keys: `image/epoch` below it refuses the build (downgrade), equal is a rebuild (reused, logged `epoch unchanged since the last release`), higher is used and recorded. It never writes `image/epoch`. Dev builds never read or write the record.
- `boot::stage()` also checks the tree it built: no `/bin/bash`, `/bin/sh`, `/usr/bin/ssh-keygen`, `/etc/ssh/sshd_config`, `/root/.ssh/*`, root hash `!`, init built with `-DNOS`.
- The release image is not boot-tested with its own keys (they stay offline); the same tree is covered by `boot-test --nos`.

## Tools
- `mke2fs`, `debugfs` and `e2fsck` (e2fsprogs, buildenv SBOM). The verity tree is computed by `nos-build` itself (`src/disk.rs`); no cryptsetup.
- Host: `mkfs.fat`, `mtools`, `sgdisk` for the ESP and the GPT.

## Test
- `nos-build boot-test [--nos]`: builds a disk with throwaway ssh credentials (and the real signing keys), boots it under QEMU/OVMF with Secure Boot on, checks the mounts (root `ro`, data `noexec`), that a file and the host key persist across a reboot, that GRUB refuses an edited `cmdline.cfg` with a stale signature, that a second disk with a partition named `nos-data` is ignored, that a `nos.data=` naming a partition of another disk makes init power off, that a lower `nos.epoch=` or a missing one is refused while a higher one boots, that a cmdline without `nos.data=` boots with `epoch not enforced`, and that a corrupted root partition is refused.
