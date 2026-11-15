# Rootfs and ssh

The rootfs is built by `nos-build disk` (`src/boot.rs` `stage`, `src/disk.rs`) into a read-only ext4 under dm-verity; see `docs/disk.md`. There is no initramfs.

## Contents
- `/init`, `/bin/bash` (the buildenv's static bash; `/bin/sh` links to it).
- `sshd`, `sshd-session`, `sshd-auth`, `ssh-keygen` (OpenSSH-portable from `sbom/rootfs.cdx.json`, built static by `nos-build disk` (`src/boot.rs`): no PAM, utmp, kerberos, security keys, ssh client, scp or sftp).
- `/etc/{passwd,group,shells,shadow,ssh/sshd_config}` from `image/etc/`, device nodes `/dev/console` and `/dev/null`, empty `/var/empty /proc /sys /run /tmp /root`.
- Built with the kernel's own `gen_init_cpio` (compiled from the pinned kernel source), fixed mtime, root:root, fixed file order.

## ssh for NOS users (NOS images, `disk --nos`)
- NOS's own stack, as in `../nos/docs/ssh-access.md`: `nos-sshd` (spawned by the watchdog when a routing table has `ssh-server`; listens inside the table's VRF; root) runs `sshd -i` per connection with `PAMServiceName nos-sshd`. `/etc/pam.d/nos-sshd`: `pam_nos.so` checks the password with `nos-watchdogd` (no local password, no shadow entry) and hands a single-use login ticket to the shell; the shell of every NOS user is `/usr/bin/nos` (symlink to `/usr/local/bin/nos`, setgid `nos`, listed in `/etc/shells`), which redeems the ticket (no second `login:`).
- Linux-PAM 1.6.1 is built from the SBOM (`nos-build` builds libpam and `pam_permit` only; no other module, no PAM config but ours) and shipped as `/lib/libpam.so.0`, `/lib/security/pam_permit.so`. `pam_nos.so` is NOS's `nos-pam` crate (a cdylib on musl, built by `nos-build nos --dynamic` against that libpam); it is 0755 because IMA appraises every file sshd maps executable. `pam_permit` is only the `session` line: Linux-PAM refuses `pam_open_session` with no session module and sshd would then end each login with exit 254.
- NOS users have no `/etc/passwd` entry: `nos-configd` writes `/run/nos-users/passwd` (uids 20000-59999). musl has no NSS, so `init/nscd.c` (~100 lines, static, uid 101, started by init) answers musl's nscd protocol on `/run/nscd/socket` from that file; sshd resolves the users through it. It serves `getpwnam`/`getpwuid` only (groups: not found, the user's gid is the uid).
- `nos-watchdogd` runs with `--child-gid 100` (privileged mode): file capabilities setuid/setgid/chown/kill on the binary, every daemon as its own role uid (10001+), `nos-sshd` as root. `/run/nos` is `1770 nos:nos`, `/run/nos-users` is created by init.
- **NOS images have no bash, no `/bin/sh`, no `ssh-keygen`, no root login (root has no shell and no password) and no ssh outside `nos-sshd`.** `sshd`, `sshd-session` and `sshd-auth` stay only because `nos-sshd` runs `sshd -i`. The bring-up shell and root ssh exist only in the default image (`disk` without `--nos`).
- NOS ssh needs configuration (an interface in a routing table and its `ssh-server`), see the `nos` CLI: `set routing-table rt1 ssh-server port 22`, then `address` (port first: the first `set` creates the object with a placeholder address).
- `nos-restd` (REST API) ships too, with the system allocator: its jemalloc global allocator is dropped in the dynamic build (each shared crate gets its own `__rust_alloc` shim, and jemalloc segfaulted on memory the other shim had allocated).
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
  `--nos` (no shell, no root ssh in the image) boots twice on one disk instead: serial login as admin, a second NIC `eth1` (10.0.3.15) put in routing table `rt1` with `ssh-server` and `rest-api`, `commit` and `save`; mounts and role uids read from what init and the watchdog print; ssh as the NOS user `admin` (wrong password refused); then a hard stop and a second boot where the saved configuration, the ssh host key and the ssh login come back by themselves.
- The shipped artifacts stay reproducible: the test only reads them.

## Known limits
- Untested: sshd's seccomp sandbox beyond these logins; behaviour under real hardware serial/NIC. No persistence, so config and host keys do not survive a reboot.
- The OpenSSH tarball is verified against Damien Miller's key pinned in `sbom/keys/` (docs/toolchain.md).
