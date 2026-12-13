# Rootfs and ssh

The rootfs is built by `nos-build disk` (`src/boot.rs` `stage`, `src/disk.rs`) into a read-only ext4 under dm-verity; see `docs/disk.md`. There is no initramfs.

## Contents
- `/init`, `/bin/bash` (the buildenv's static bash; `/bin/sh` links to it).
- `sshd`, `sshd-session`, `sshd-auth`, `ssh-keygen` (OpenSSH-portable from `sbom/rootfs.cdx.json`, built static by `nos-build disk` (`src/boot.rs`): no PAM, utmp, kerberos, security keys, ssh client, scp or sftp).
- `/etc/{passwd,group,shells,shadow,ssh/sshd_config}` from `image/etc/`, device nodes `/dev/console` and `/dev/null`, empty `/var/empty /proc /sys /run /tmp /root`.
- Built with the kernel's own `gen_init_cpio` (compiled from the pinned kernel source), fixed mtime, root:root, fixed file order.

## NOS in the image (`disk --nos`): the manifest
NOS's `packaging/manifest.json` says what an image must provide. `image/nos-manifest.json` is its reviewed byte copy, and everything NOS in the image is generated from it (`src/manifest.rs`).

### Move to a newer NOS
1. `nos-build nos --src <nos checkout>` (builds, and leaves the source's manifest and `pam/nos-sshd.pam` in `out/nos/`).
2. `diff image/nos-manifest.json <nos checkout>/packaging/manifest.json` and review it: a new binary, capability, user, directory, sysctl or kernel symbol is attack surface.
3. `cp <nos checkout>/packaging/manifest.json image/nos-manifest.json`, then `nos-build nos` again if the source moved, `nos-build boot` if kernel symbols changed, and `nos-build disk --nos`.
- `disk`, `boot-test` and releases fail while the source's manifest differs from the copy, or the `auth`/`account` lines of its PAM stack differ from `image/etc/pam.d/nos-sshd` (we keep our own `session` line).
- The parser refuses unknown top-level keys, unknown keys of binaries, modules and `build.musl`, unknown capability names, a `version` other than 1, and capability binaries that are world-accessible.

### What comes from it
| Manifest | In the image |
|---|---|
| `binaries` (musl ones) | `/usr/local/bin/*`, mode and group as listed (default `0755 root`); capability binaries `0750 root:nos`, `nos` `2755 root:nos`; `security.capability` xattrs. A missing binary fails the build; an unlisted one never ships |
| `modules` | `/lib/security/pam_nos.so` (the glibc NSS module is skipped) |
| `group`, `users`, `own_group` | `/etc/{passwd,group}`: group `nos` 991, `nos` 991, `nos-wd` 990, one role uid per daemon (10001+), `nos-nscd` 989 with its own group; all `/bin/false`, no password |
| `directories` | created by init: `/run/nos` (1770), `/var/lib/nos` (0750 `nos-wd:nos`, also the data partition's root), `/run/nos-users`, `/run/nscd`, `/run/nos-sshd`, `/run/sshd`, `/tmp` |
| `entrypoint` | init's service: `nos-watchdogd --child-gid 991` as `nos-wd` |
| `files` | `/etc/machine-id` -> `/var/lib/nos/machine-id` (created once by the watchdog, persistent) |
| `sysctls` | written by init after its hardening table; `host.minimum_sysctls` checked at build time |
| `kernel` | audited by `nos-build kernel` (docs/kernel.md) |
| `build.musl` | how `nos-build nos` builds: profile `release-shared`, `RUSTFLAGS`, `AWS_LC_SYS_STATIC=0`, the `shared` features |

- Not shipped: `dev.binaries` (`nos-provision`, the stubs), `dev.tools`.

## ssh for NOS users (NOS images)
- NOS's own stack, as in `../nos/docs/ssh-access.md`: `nos-sshd` (spawned by the watchdog when a routing table has `ssh-server`; listens inside the table's VRF; root) runs `sshd -i` per connection with `PAMServiceName nos-sshd`. `/etc/pam.d/nos-sshd`: `pam_nos.so` checks the password with `nos-watchdogd` (no local password, no shadow entry) and hands a single-use login ticket to the shell; the shell of every NOS user is `/usr/bin/nos` (symlink to `/usr/local/bin/nos`, setgid `nos`, listed in `/etc/shells`), which redeems the ticket (no second `login:`).
- Linux-PAM 1.6.1 is built from the SBOM (`nos-build` builds libpam and `pam_permit` only; no other module, no PAM config but ours) and shipped as `/lib/libpam.so.0`, `/lib/security/pam_permit.so`. `pam_nos.so` is NOS's `nos-pam` crate, built by `nos-build nos` against that libpam; it is 0755 because IMA appraises every file sshd maps executable. `pam_permit` is only the `session` line: Linux-PAM refuses `pam_open_session` with no session module and sshd would then end each login with exit 254.
- NOS users have no `/etc/passwd` entry: `nos-configd` writes `/run/nos-users/passwd` (uids 20000-59999). musl has no NSS, so NOS's `nos-nscd` (uid 989, started by the watchdog, sandboxes itself) answers musl's nscd protocol on `/run/nscd/socket` from that file.
- Shared objects in `/lib`: `libnos_dylib.so`, `libstd-*.so`, `libaws_lc_*_crypto.so`, musl, libcrypto, libz, libpam.
- **NOS images have no bash, no `/bin/sh`, no `ssh-keygen`, no root login (root has no shell and no password) and no ssh outside `nos-sshd`.** `sshd`, `sshd-session` and `sshd-auth` stay only because `nos-sshd` runs `sshd -i`. The bring-up shell and root ssh exist only in the default image (`disk` without `--nos`).
- NOS ssh needs configuration (an interface in a routing table and its `ssh-server`), see the `nos` CLI: `set routing-table rt1 ssh-server port 22`, then `address` (port first: the first `set` creates the object with a placeholder address).
- Not done: restricting which NOS users may log in over ssh (NOS #1001).

## sshd (bring-up)
- Public key and password, root login, `UsePAM no`, no forwarding or X11, `MaxAuthTries 3`, `LoginGraceTime 30`. Host key is generated at every boot (changes each boot until persistence exists).
- **Replaced for NOS users** by the PAM stack above; this root ssh stays only for bring-up and the boot test.

## Credentials are build inputs, never in git
- Default image: root locked (`!`), `image/authorized_keys` empty: no remote login.
- To log in: put public keys in `image/authorized_keys`, and optionally a sha512-crypt hash (`mkpasswd -m sha-512`) in the gitignored `image/local/root.hash`. `nos-build disk --creds <dir>` takes `authorized_keys` and `root.hash` from another directory instead (the boot test does this with throwaway credentials).

## Reproducibility
- The cpio hash is identical across rebuilds and across the bookworm and trixie buildenv chains (`c66f050c…`).

## Boot test (`nos-build boot-test`, runs on the host)
- Needs qemu, OVMF, KVM, mtools, sgdisk, ssh, mkpasswd. It builds a throwaway ESP disk and a test rootfs with throwaway credentials, then boots twice under OVMF:
  1. No network config: serial login runs commands; ssh is **not** reachable; `kill -USR2 1` powers the VM off.
  2. `nos.ip=10.0.2.15/24` through the optional `cmdline.cfg` on the ESP: ssh by key, ssh by password, wrong password rejected, TCP forwarding refused, poweroff.
  `--nos` (no shell, no root ssh in the image) first checks the built disk offline (every manifest binary's mode, group and `security.capability`, no capability anywhere else, the data partition's owner and mode), then boots twice on one disk with an init built with `-DBOOT_TEST`, which reports each process's uid, gid and CapEff and `/etc/machine-id` on the console: serial login as admin, `eth1` (10.0.3.15) in routing table `rt1` with `ssh-server` and `rest-api`, one object of every kind that starts a daemon, `commit` and `save`; every daemon must run with the manifest's ids and capabilities; ssh as the NOS user `admin` (wrong password refused); then a hard stop and a second boot where configuration, ssh host key, machine-id and ssh login come back.
- The shipped artifacts stay reproducible: the test only reads them.

## Known limits
- Untested: sshd's seccomp sandbox beyond these logins; behaviour under real hardware serial/NIC. No persistence, so config and host keys do not survive a reboot.
- The OpenSSH tarball is verified against Damien Miller's key pinned in `sbom/keys/` (docs/toolchain.md).
