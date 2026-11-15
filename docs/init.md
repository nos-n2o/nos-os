# Init (`init/init.c`)

PID 1 in about 190 lines of C, built static with the toolchain (`nos-build disk`). Everything it does is visible in the source; there is no config file.

## What it does
- Mounts `/proc /sys /dev` (devtmpfs) `/dev/pts /run /tmp`; brings `lo` up.
- Optional network: `nos.ip=A.B.C.D/N` (and `nos.if=`, default `eth0`) on the kernel command line sets one IPv4 address with ioctls. Absent means no network at all (default). NOS will configure addressing later.
- NOS images (`-DNOS`) also run `/usr/sbin/nscd` (uid 101, `init/nscd.c`: musl has no NSS, this serves the NOS users written by nos-configd) and start `nos-watchdogd --child-gid 100`; init creates `/run/nos` (1770), `/run/nos-users` and `/run/nscd`.
- Runs a **compile-time service table**: (default image only: NOS images have none of these) a oneshot `ssh-keygen` (per-boot ed25519 host key into tmpfs, so no key is baked into the image), `sshd -D -e` respawned, and `LOGIN_PROG` respawned on `/dev/ttyS0` with its own session and controlling tty. A service whose binary is missing is skipped with a log line.
- Reaps children; respawns with a 1 s backoff.
- Signals: `SIGTERM`/`SIGINT` (ctrl-alt-del) reboot, `SIGUSR1` halt, `SIGUSR2` poweroff. Each sends SIGTERM to all, waits about 3 s, SIGKILL, `sync`, `reboot(2)`.

## Not done on purpose
- No dependency graph, config parser, cgroups, udev, log daemon (services write to the console), or readiness protocol.

## Serial console
- GRUB uses the serial port, the kernel boots with `console=ttyS0,115200n8`, and init starts the login program on `ttyS0`.
- **Bring-up login program is bash with no authentication on the serial console** (the physical console is the trust boundary). Change `LOGIN_PROG` in `init.c` to `nos` once it runs here; `nos` authenticates itself.

## NOS later
- `nos-watchdogd` is not written to be PID 1 (no explicit reaping), so it will run as a child of this init: add it to the table, with `/run/nos`, `/var/lib/nos` and the `nos` user in the rootfs. NOS binaries are glibc today; a musl build is a separate step.

## Login
- With `-DNOS` init starts `/usr/local/bin/nos` on ttyS0 as uid 100 instead of bash. `nos-configd` seeds `admin`/`admin` when the config has no users; the login goes through `nos-watchdogd`, so it works once the daemons are up.
- `boot-test --nos` checks the login prompt, `admin`/`admin` reaching the shell, then configures and saves over the serial console and logs in over ssh as a NOS user (no shell, no root ssh in the image; the VM is stopped hard). The harness answers reedline's cursor-position query like a terminal.

- IMA: after the mounts init mounts securityfs and writes the appraisal policy (exec and exec-mmap need an `imasig` signature); if that fails it powers off instead of running without it. A service whose binary is refused logs `nos-init: exec <path>: Permission denied`.
