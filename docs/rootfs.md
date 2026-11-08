# Rootfs (initramfs) and ssh

`nos-build initramfs` writes `out/<OUT>/boot/initramfs.cpio.zst` and `initramfs.cpio.sha256` (hash of the uncompressed cpio; zstd output varies by version). GRUB loads it with `initrd`; the kernel unpacks it into RAM. Nothing is persistent yet.

## Contents
- `/init`, `/bin/bash` (the buildenv's static bash; `/bin/sh` links to it).
- `sshd`, `sshd-session`, `sshd-auth`, `ssh-keygen` (OpenSSH-portable from `sbom/rootfs.cdx.json`, built static by `nos-build initramfs` (`src/boot.rs`): no PAM, utmp, kerberos, security keys, ssh client, scp or sftp).
- `/etc/{passwd,group,shells,shadow,ssh/sshd_config}` from `image/etc/`, device nodes `/dev/console` and `/dev/null`, empty `/var/empty /proc /sys /run /tmp /root`.
- Built with the kernel's own `gen_init_cpio` (compiled from the pinned kernel source), fixed mtime, root:root, fixed file order.

## sshd (bring-up)
- Public key and password, root login, `UsePAM no`, no forwarding or X11, `MaxAuthTries 3`, `LoginGraceTime 30`. Host key is generated at every boot (changes each boot until persistence exists).
- **Planned:** `AuthenticationMethods none` plus `ForceCommand nos`, so NOS's own argon2id login is the only authentication.

## Credentials are build inputs, never in git
- Default image: root locked (`!`), `image/authorized_keys` empty: no remote login.
- To log in: put public keys in `image/authorized_keys`, and optionally a sha512-crypt hash (`mkpasswd -m sha-512`) in the gitignored `image/local/root.hash`. `nos-build initramfs --creds <dir>` takes `authorized_keys` and `root.hash` from another directory instead (the boot test does this with throwaway credentials).

## Reproducibility
- The cpio hash is identical across rebuilds and across the bookworm and trixie buildenv chains (`c66f050c…`).

## Boot test (`nos-build boot-test`, runs on the host)
- Needs qemu, OVMF, KVM, mtools, sgdisk, ssh, mkpasswd. It builds a throwaway ESP disk and a test rootfs with throwaway credentials, then boots twice under OVMF:
  1. No network config: serial login runs commands; ssh is **not** reachable; `kill -USR2 1` powers the VM off.
  2. `nos.ip=10.0.2.15/24` through the optional `cmdline.cfg` on the ESP: ssh by key, ssh by password, wrong password rejected, TCP forwarding refused, poweroff.
- The shipped artifacts stay reproducible: the test only reads them.

## Known limits
- Untested: sshd's seccomp sandbox beyond these logins; behaviour under real hardware serial/NIC. No persistence, so config and host keys do not survive a reboot.
- Hashes of the OpenSSH tarball are trust-on-first-use (issue #1).
