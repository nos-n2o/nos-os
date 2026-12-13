# Container image

`nos-build container` packs the prod NOS tree (`src/boot.rs` `stage`, `src/container.rs`) as an OCI image layout archive. `--dev` packs the dev tree (docs/rootfs.md).

## Build, load, check
- `nos-build nos` then `nos-build container`: `out/container/nos-container.tar` and `SHA256SUMS`. No signing keys and no credentials are read.
- `docker load -i out/container/nos-container.tar` (tag `nos-os:prod`; dev: `out/container-dev/`, `nos-os:dev`).
- `nos-build container-test`: loads the prod archive and checks it (host: docker, curl, ssh, the `vrf` module).
- Same inputs give the same bytes: sorted entries, fixed mtime (`SOURCE_DATE_EPOCH`), ids and modes from the manifest, PAX records only for `security.capability`.
- `container --release` is accepted: the tree checks are the same, no key is needed.
- The container's `/etc/group` has `tty:x:5:` (no members), which the disk does not need: Docker's ptys are `gid=5,mode=620`, and without the group sshd would have to `chmod` them, which needs `CAP_FOWNER`.

## Run contract
| Setting | Value | Why |
|---|---|---|
| Root filesystem | `--read-only` | nothing writable is in the image |
| Capabilities | `--cap-drop ALL`, then `NET_ADMIN NET_RAW NET_BIND_SERVICE SYS_TIME SETUID SETGID CHOWN KILL SYS_CHROOT SETPCAP` | a file capability outside the bounding set makes exec fail with `EPERM` |
| Volume | `/var/lib/nos` | configuration, ssh host key, machine-id (created by the watchdog) |
| tmpfs | `/run/nos` (990:991, 1770), `/run/nos-users` (10001:991), `/run/nos-sshd`, `/run/nscd` (989:989), `/tmp` | sockets and generated files |
| Sysctls | the manifest's 4 `ignore_routes_with_linkdown` | the daemons expect them |
| Security options | `apparmor=unconfined`; **no** `no-new-privileges` (it disables file capabilities) | the daemons mount and sandbox themselves |
| `/proc/sys/net` | writable, the rest of `/proc/sys` read-only | the daemons set interface sysctls (nos#1872) |

## Start it with the Engine API
Only the Engine API can express the read-only and masked path lists (`docker run` and Compose cannot). This is the body `container-test` uses (create the volume and the network first):

```sh
curl -sS --unix-socket /var/run/docker.sock -H 'Content-Type: application/json' -d @nos.json 'http://localhost/containers/create?name=nos'
docker start nos
```

```json
{
  "Image": "nos-os:prod",
  "HostConfig": {
    "ReadonlyRootfs": true,
    "CapDrop": ["ALL"],
    "CapAdd": ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SYS_TIME", "SETUID", "SETGID", "CHOWN", "KILL", "SYS_CHROOT", "SETPCAP"],
    "SecurityOpt": ["apparmor=unconfined"],
    "Sysctls": {
      "net.ipv4.conf.all.ignore_routes_with_linkdown": "1",
      "net.ipv4.conf.default.ignore_routes_with_linkdown": "1",
      "net.ipv6.conf.all.ignore_routes_with_linkdown": "1",
      "net.ipv6.conf.default.ignore_routes_with_linkdown": "1"
    },
    "Tmpfs": {
      "/run/nos": "uid=990,gid=991,mode=1770",
      "/run/nos-users": "uid=10001,gid=991,mode=0755",
      "/run/nos-sshd": "uid=0,gid=0,mode=0755",
      "/run/nscd": "uid=989,gid=989,mode=0755",
      "/tmp": "uid=0,gid=0,mode=1777"
    },
    "Binds": ["nos-data:/var/lib/nos"],
    "MaskedPaths": ["/proc/asound", "/proc/acpi", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"],
    "ReadonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sysrq-trigger", "/proc/sys/abi", "/proc/sys/debug", "/proc/sys/dev", "/proc/sys/fs", "/proc/sys/kernel", "/proc/sys/user", "/proc/sys/vm"],
    "NetworkMode": "nos-mgmt"
  }
}
```

- Compose users fall back to `security_opt: [systempaths=unconfined]`, which also unmasks and makes writable the rest of `/proc` and `/sys/firmware`: a wider surface than the body above.
- Residual with either: files under `/proc/sys/net` that are global to the host's init namespace (`tcp_mem`).
- Docker does not promise which network gets which `ethN`: name each data-plane interface (Docker 28 or newer), `docker network connect --driver-opt com.docker.network.endpoint.ifname=eth1 <network> nos`.
- Add data-plane networks that way; configure with `docker exec -i -u nos nos /usr/local/bin/nos`, or over ssh and REST once `ssh-server` and `rest-api` are set.

## What the host must provide
- The manifest's kernel modules (`image/nos-manifest.json` `kernel.modules`): a container cannot load them.
- `kernel.yama.ptrace_scope >= 2`.
- Linux 6.3 or newer (MDWE).

## Attack surface
| Compared with | Difference |
|---|---|
| NOS's Docker `runtime` image | removed: glibc Debian, shell, coreutils, apt, nano (`edit source` has no editor), test stubs, `nos-provision` |
| The prod disk | **not in the container**: kernel, init, IMA appraisal, dm-verity, lockdown, Secure Boot, anti-rollback epoch, init's sysctl hardening. The host kernel decides all of these; integrity is only the image digest |
| Added | a deliverable with file capabilities; a root `nos-sshd`/`sshd` inside a container that runs without AppArmor |
