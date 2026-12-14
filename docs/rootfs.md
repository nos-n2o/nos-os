# Rootfs and ssh

One list of files (`src/boot.rs` `stage`) feeds both packagings: the disk (`src/disk.rs`: read-only ext4 under dm-verity, docs/disk.md) and the container (`src/container.rs`, docs/container.md). There is no initramfs.

## Contents
- The NOS payload (below), musl's loader, `libcrypto`, `libz`, `libpam`, `sshd`, `sshd-session`, `sshd-auth` (OpenSSH-portable from `sbom/rootfs.cdx.json`, built with PAM: no utmp, kerberos, security keys, ssh client, scp or sftp).
- `/etc/{passwd,group,shells,shadow}` (`image/etc/` plus the manifest's users), `/etc/pam.d/nos-sshd`, empty `/var/empty /proc /sys /run /tmp /root`.
- No shell, no `ssh-keygen`, no root login (root has no shell and no password), no ssh outside `nos-sshd`.

| Only on the disk | Only in the container |
|---|---|
| `/sbin/init`, `/etc/keys/x509_ima.der`, `/dev`, `/root/.ssh` (empty) | the manifest's directories baked with owner and mode (on disk, init creates them at boot) |

## Dev image (`disk --dev`, `container --dev`)
The prod list plus `DEV_FILES` (`src/boot.rs`) and the manifest's `dev.binaries`. A prod build refuses any of them, so nothing of it can be released.

| Added | Source | Why |
|---|---|---|
| `bash`, `/bin/sh`; root's shell is `/bin/bash` | buildenv | `sh -c`, `/dev/tcp` |
| busybox `arping awk cat grep head rm sleep stat tail test timeout tr wc` and `ping` | `sbom/dev.cdx.json` | what the NOS e2e suite runs in a router. `ping` is a second copy with `cap_net_raw`, `0750 root:nos` |
| `ip` (iproute2, optional libraries off), `tcpdump` (libpcap, static) | `sbom/dev.cdx.json` | e2e and debugging |
| `pamtester` (unsigned upstream), `getent` (`image/dev/getent.c`, passwd only) | `sbom/dev.cdx.json`, ours | the `pam` and `aaa` phases; musl asks `nos-nscd` |
| the stubs and `nos-provision`, with the manifest's capabilities | `nos-build nos --dev` | `rpki`, `ztp`, `ntp`, `aaa`, `pki` |
| user `nobody` | generated | `pam` execs as `nobody` |
| disk only in effect: root `sshd` on port 2022, `ssh-keygen`, `image/dev/sshd_config`, `/root/.ssh/authorized_keys` | `image/dev/`, creds | getting in (the container has no init and no keys) |

- No kernel change: dev and prod share the kernel and GRUB.

## Run the NOS e2e suite on the dev container
1. `nos-build nos --dev --src <nos checkout>`, `nos-build container --dev`, `docker load -i out/container-dev/nos-container.tar`.
2. In the nos checkout: `IMAGE=nos-os:dev tools/ci/e2e-preflight.sh` (host kernel modules: nos `docs/architecture/e2e-harness.md`).
3. `NOS_E2E_IMAGE=nos-os:dev cargo run --release -p nos-e2e -- <group>` for each of `-- groups`.

## NOS in the image: the manifest
NOS's `packaging/manifest.json` says what an image must provide. `image/nos-manifest.json` is its reviewed byte copy, and everything NOS in the image is generated from it (`src/manifest.rs`).

### Move to a newer NOS
1. `nos-build nos --src <nos checkout>` (builds, and leaves the source's manifest and `pam/nos-sshd.pam` in `out/nos/`).
2. `diff image/nos-manifest.json <nos checkout>/packaging/manifest.json` and review it: a new binary, capability, user, directory, sysctl or kernel symbol is attack surface.
3. `cp <nos checkout>/packaging/manifest.json image/nos-manifest.json`, then `nos-build nos` again if the source moved, `nos-build boot` if kernel symbols changed, and `nos-build disk --nos`.
- `--dev` builds only warn on a difference and use the source's manifest, to try a change before reviewing it.
- `disk --nos`, `container`, `boot-test --nos` and releases fail while the source's manifest differs from the copy, or the `auth`/`account` lines of its PAM stack differ from `image/etc/pam.d/nos-sshd` (we keep our own `session` line).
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

- Not shipped in prod: `dev.binaries` (`nos-provision`, the stubs), `dev.tools`.

## ssh for NOS users
- NOS's own stack, as in `../nos/docs/ssh-access.md`: `nos-sshd` (spawned by the watchdog when a routing table has `ssh-server`; listens inside the table's VRF; root) runs `sshd -i` per connection with `PAMServiceName nos-sshd`. `/etc/pam.d/nos-sshd`: `pam_nos.so` checks the password with `nos-watchdogd` (no local password, no shadow entry) and hands a single-use login ticket to the shell; the shell of every NOS user is `/usr/bin/nos` (symlink to `/usr/local/bin/nos`, setgid `nos`, listed in `/etc/shells`), which redeems the ticket (no second `login:`).
- Linux-PAM 1.6.1 is built from the SBOM (`nos-build` builds libpam and `pam_permit` only; no other module, no PAM config but ours) and shipped as `/lib/libpam.so.0`, `/lib/security/pam_permit.so`. `pam_nos.so` is NOS's `nos-pam` crate, built by `nos-build nos` against that libpam; it is 0755 because IMA appraises every file sshd maps executable. `pam_permit` is only the `session` line: Linux-PAM refuses `pam_open_session` with no session module and sshd would then end each login with exit 254.
- NOS users have no `/etc/passwd` entry: `nos-configd` writes `/run/nos-users/passwd` (uids 20000-59999). musl has no NSS, so NOS's `nos-nscd` (uid 989, started by the watchdog, sandboxes itself) answers musl's nscd protocol on `/run/nscd/socket` from that file.
- Shared objects in `/lib`: `libnos_dylib.so`, `libstd-*.so`, `libaws_lc_*_crypto.so`, musl, libcrypto, libz, libpam.
- `sshd`, `sshd-session` and `sshd-auth` ship only because `nos-sshd` runs `sshd -i`.
- NOS ssh needs configuration (an interface in a routing table and its `ssh-server`), see the `nos` CLI: `set routing-table rt1 ssh-server port 22`, then `address` (port first: the first `set` creates the object with a placeholder address).
- Not done: restricting which NOS users may log in over ssh (NOS #1001).

## Root sshd (dev disk only)
- Port 2022, public key and password, root login, `UsePAM no`, no forwarding or X11, `MaxAuthTries 3`, `LoginGraceTime 30`. Host key made once in `/var/lib/nos/devssh`.

## Credentials are build inputs, never in git
- Only the dev image has any. Prod images and containers read no credentials.
- Dev: put public keys in `image/authorized_keys`, and optionally a sha512-crypt hash (`mkpasswd -m sha-512`) in the gitignored `image/local/root.hash`; `--creds <dir>` takes them from another directory (the boot test does this with throwaway ones). Without a hash root's password is `*`: key login and the console only.

## Boot test (`nos-build boot-test`, runs on the host)
- Needs qemu, OVMF, KVM, mtools, sgdisk, ssh, mkpasswd. It builds a test disk with throwaway credentials and boots it under OVMF.
- `--dev` boots it several times, through the serial shell and root ssh:
  1. No network config: serial login runs commands; ssh is **not** reachable; `kill -USR2 1` powers the VM off.
  2. `nos.ip=10.0.2.15/24` through the optional `cmdline.cfg` on the ESP: ssh by key, ssh by password, wrong password rejected, TCP forwarding refused, the dev tools run, poweroff.
  3. Persistence, a hostile second disk, the anti-rollback epoch, a stale signature, a tampered root, an unsigned bootloader, an unsigned executable.
- `--nos` (no shell, no root ssh in the image) first checks the built disk offline (every manifest binary's mode, group and `security.capability`, no capability anywhere else, the data partition's owner and mode), then boots twice on one disk with an init built with `-DBOOT_TEST`, which reports each process's uid, gid and CapEff and `/etc/machine-id` on the console: serial login as admin, `eth1` (10.0.3.15) in routing table `rt1` with `ssh-server` and `rest-api`, one object of every kind that starts a daemon, `commit` and `save`; every daemon must run with the manifest's ids and capabilities; ssh as the NOS user `admin` (wrong password refused); then a hard stop and a second boot where configuration, ssh host key, machine-id and ssh login come back.
- The shipped artifacts stay reproducible: the test only reads them.

## Known limits
- Untested: sshd's seccomp sandbox beyond these logins; behaviour under real hardware serial/NIC.
- The OpenSSH tarball is verified against Damien Miller's key pinned in `sbom/keys/` (docs/toolchain.md).
