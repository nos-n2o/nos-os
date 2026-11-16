# Init (`init/init.c`)

PID 1 in about 190 lines of C, built static with the toolchain (`nos-build disk`). Everything it does is visible in the source; there is no config file.

## What it does
- Mounts `/proc /sys /dev` (devtmpfs) `/dev/pts /run /tmp`; brings `lo` up.
- Optional network: `nos.ip=A.B.C.D/N` (and `nos.if=`, default `eth0`) on the kernel command line sets one IPv4 address with ioctls. Absent means no network at all (default). NOS will configure addressing later.
- NOS images (`-DNOS`) also run `/usr/sbin/nscd` (uid 101, `init/nscd.c`: musl has no NSS, this serves the NOS users written by nos-configd) and start `nos-watchdogd --child-gid 100`; init creates `/run/nos` (1770), `/run/nos-users` and `/run/nscd`.
- A `--release` disk always has init built with `-DNOS` (no service table, no shell login); `boot::stage()` fails the build otherwise.
- Runs a **compile-time service table**: (default image only: NOS images have none of these) a oneshot `ssh-keygen` (per-boot ed25519 host key into tmpfs, so no key is baked into the image), `sshd -D -e` respawned, and `LOGIN_PROG` respawned on `/dev/ttyS0` with its own session and controlling tty. A service whose binary is missing is skipped with a log line.
- Reaps children; respawns with a 1 s backoff.
- Signals: `SIGTERM`/`SIGINT` (ctrl-alt-del) reboot, `SIGUSR1` halt, `SIGUSR2` poweroff. Each sends SIGTERM to all, waits about 3 s, SIGKILL, `sync`, `reboot(2)`.

## Not done on purpose
- No dependency graph, config parser, cgroups, udev, log daemon (services write to the console), or readiness protocol.

## Sysctls
- `sysctls_set()` runs right after the `/proc` mount, before IMA, mounts and services, so nothing runs under the defaults. Keys are `a.b.c` and become `/proc/sys/a/b/c`; every value is written with a trailing newline.
- A failed write logs `nos-init: sysctl <key>: <error>`, syncs and powers off (like the IMA policy). The table therefore lists only keys that exist in this kernel; adding a row means checking the kernel config has the knob, then raising `SYSCTLS` in `src/bootest.rs`.
- On success init logs `nos-init: sysctl: N set` (the NOS image has no shell: `boot-test --nos` asserts this line; the default image reads six values back over ssh). It also sets `RLIMIT_CORE=0` for itself and all children.

| Key | Value | Why |
|---|---|---|
| `kernel.kptr_restrict` | 2 | no kernel pointers in `/proc`, even for root |
| `kernel.perf_event_paranoid` | 2 | upstream maximum (3 is a Debian patch and would be EINVAL); `PERF_EVENTS` cannot be built out on x86 |
| `kernel.yama.ptrace_scope` | 3 | no ptrace, until reboot |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | 1 | link TOCTOU in sticky dirs |
| `fs.protected_fifos`, `fs.protected_regular` | 2 | same for fifos and regular files in sticky dirs |
| `vm.memfd_noexec` | 2 | no executable memfds (IMA cannot appraise them); the knob exists because `PID_NS` is built, see kernel.md |
| `vm.mmap_min_addr` | 65536 | NULL-deref exploits; same as the compiled default, explicit here |
| `net.ipv4.conf.{all,default}.{accept_redirects,send_redirects,accept_source_route}` | 0 | no ICMP redirect or source-route routing manipulation |
| `net.ipv6.conf.{all,default}.{accept_redirects,accept_source_route}` | 0 | same for IPv6 |

- Absent on purpose (the knob does not exist because the feature is built out; `COREDUMP` is in `kernel/forbidden.txt`): `kernel.core_pattern`, `fs.suid_dumpable` (no `COREDUMP`: no core dumps at all), `kernel.kexec_load_disabled` (no `KEXEC`), `dev.tty.ldisc_autoload` (no modules).
- Left to NOS: `net.ipv4.ip_forward`, `rp_filter`, `log_martians` (routing policy).

## Serial console
- GRUB uses the serial port, the kernel boots with `console=ttyS0,115200n8`, and init starts the login program on `ttyS0`.
- **Bring-up login program is bash with no authentication on the serial console** (the physical console is the trust boundary). Change `LOGIN_PROG` in `init.c` to `nos` once it runs here; `nos` authenticates itself.

## NOS later
- `nos-watchdogd` is not written to be PID 1 (no explicit reaping), so it will run as a child of this init: add it to the table, with `/run/nos`, `/var/lib/nos` and the `nos` user in the rootfs. NOS binaries are glibc today; a musl build is a separate step.

## Login
- With `-DNOS` init starts `/usr/local/bin/nos` on ttyS0 as uid 100 instead of bash. `nos-configd` seeds `admin`/`admin` when the config has no users; the login goes through `nos-watchdogd`, so it works once the daemons are up.
- `boot-test --nos` checks the login prompt, `admin`/`admin` reaching the shell, then configures and saves over the serial console and logs in over ssh as a NOS user (no shell, no root ssh in the image; the VM is stopped hard). The harness answers reedline's cursor-position query like a terminal.

- Data partition (`mount_data`): `nos.data=PARTUUID=<uuid>` from the signed kernel command line (`cmdline_get`, also used for `nos.ip=`/`nos.if=`) is looked up in the GPT of the disk below `dm-0` (sysfs gives the disk, `/dev/<disk>` the table; sysfs does not expose PARTUUID), mounted `nosuid,nodev,noexec` on `/var/lib/nos` and logged as `nos-init: data partition vda3`. Not found: logged `no data partition`, no mount, `/var/lib/nos` stays on the read-only root; with `nos.data=` declared that is fatal (see Anti-rollback). The table is not covered by verity, so the parser checks the `EFI PART` signature, entry size (>= 128, multiple of 8), an entry array of at most 128 KiB and the header's LBA; any anomaly means "not found". The logical sector size comes from sysfs `queue/logical_block_size` (512 or 4096; anything else: logged, no mount).
- `cargo test` (`src/bootest.rs`, `gpt_tests`) compiles `init/init.c` with host gcc as `-DGPT_TEST -Dmain=init_main` and runs `gpt_find` (the parser behind the `rd` read hook) on crafted images: valid tables at 512 and 4096 bytes per sector, a mixed-endian GUID match, PARTUUID absent, bad signature, entry size < 128 or not a multiple of 8, zero entries, entry array over 128 KiB, entry LBA 0 or >= 2^40. A missing host gcc fails the test. The shipped init never defines `GPT_TEST`.
- IMA: after the mounts init mounts securityfs and writes the appraisal policy (exec and exec-mmap need an `imasig` signature); if that fails it powers off instead of running without it. A service whose binary is refused logs `nos-init: exec <path>: Permission denied`.

## Anti-rollback
- The signed `cmdline.cfg` carries `nos.epoch=N` (from the committed `image/epoch`). Init stores the highest epoch ever booted in `/var/lib/nos/epoch` (root, 0600) and powers off when N is lower: an older release put back on the ESP and root partition does not boot.
- Order: `mount_data()`, then the check (missing file = 0), then the stored value is raised (tmp file, `fsync`, `rename`, `fsync` of the directory) just before `nos-init: ready`. A boot that fails earlier never raises it. Failing to store it also powers off.
- Refuses (logged, then power off): no valid `nos.epoch=` on the cmdline; `nos.data=` on the cmdline but the partition not mounted (a hidden or wrong-disk data partition must not switch the check off); `epoch N < M`.
- No `nos.data=` at all (an image without persistence): boots, logged `epoch not enforced`.
- Limits (`ponytail:` in `init/init.c`): a file on `nos-data` can be deleted or reset by anyone with disk access, by a compromised uid-100 NOS (it owns the directory), and a full-disk rollback restores it with the old image. Images built before this are not protected: close them by rotating the signing keys or `dbx`. The upgrade is a TPM NV counter (separate issue).
- Bump `image/epoch` by hand for every security-relevant release. Key rotation per epoch waits for the installer.
