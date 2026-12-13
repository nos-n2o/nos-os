# Kernel

Linux 6.12.116 (pinned in `sbom/toolchain.cdx.json`, the single place for the kernel version), built offline in `nos-os-buildenv` by `nos-build kernel` (`src/boot.rs`): `make tinyconfig`, then `kernel/fragments/*.config`, then `olddefconfig`, then an audit, then `bzImage` (EFI stub, boots directly).

## Config
- `kernel/fragments/base.config`: x86_64, ACPI/PCI, EFI stub, serial console, proc/sys/devtmpfs/tmpfs, virtio net/blk, `UNIX98_PTYS` (ssh), `HW_RANDOM_VIRTIO` (entropy at boot). tinyconfig's size-first defaults that fight us are reverted here (`SHMEM`, `SLUB_TINY` off, `LEGACY_PTYS` off).
- `kernel/fragments/net.config`: what NOS needs, mapped from a read-only scan of the NOS repo (it names no `CONFIG_*`, so this is a mapping, not a quote):

  | NOS feature | Kconfig | Evidence (NOS repo) |
  |---|---|---|
  | rtnetlink, IPv4/6, Unix sockets | `NET INET IPV6 UNIX` | `rib/src/driver/route_channel.rs` |
  | VRF | `NET_VRF NET_L3_MASTER_DEV` | `rib/src/driver/linux.rs` |
  | bridge, VLAN, dummy, bonding, VXLAN, IPIP | `BRIDGE VLAN_8021Q DUMMY BONDING VXLAN NET_IPIP NET_IP_TUNNEL` | `interface/`, `fdb/`, `rib/` drivers |
  | multipath, tables | `IP_ADVANCED_ROUTER IP_MULTIPLE_TABLES IP_ROUTE_MULTIPATH IPV6_MULTIPLE_TABLES IPV6_ROUTER_PREF IP_MULTICAST` | `rib/CLAUDE.md` |
  | tc (clsact, flower, fw, skbedit, gact, mirred, sample) | `NET_SCHED NET_CLS NET_CLS_ACT NET_SCH_INGRESS NET_CLS_FLOWER NET_CLS_FW NET_ACT_SKBEDIT NET_ACT_GACT NET_ACT_MIRRED NET_ACT_SAMPLE PSAMPLE` | `packaging/manifest.json`, `tc/`, `sflow/` |
  | MPLS | `MPLS LWTUNNEL MPLS_ROUTING MPLS_IPTUNNEL` | manifest (`mpls_router`, `mpls_iptunnel`) |
  | macvlan (VRRP) | `MACVLAN` | manifest `kernel.features` |
  | multicast routing, PIM | `IP_MROUTE IP_MROUTE_MULTIPLE_TABLES IP_PIMSM_V2 IPV6_MROUTE IPV6_MROUTE_MULTIPLE_TABLES IPV6_PIMSM_V2` | manifest `kernel.features` |
  | LACP/LLDP raw L2 | `PACKET` | `l2-socket/src/lib.rs` |
  | TCP-MD5 / TCP-AO | `TCP_MD5SIG TCP_AO CRYPTO CRYPTO_MD5 CRYPTO_HMAC CRYPTO_SHA1 CRYPTO_CMAC CRYPTO_AES` | `tcp-auth/src/lib.rs` |
  | sysctls (`udp_l3mdev_accept`, `ip_forward`) | `SYSCTL PROC_SYSCTL` | `tools/e2e/src/phases/bgp.rs` |

  Nexthop objects need no symbol (`CONFIG_NEXTHOP` does not exist; they come with `INET`). `NET_CLS_FW` does not pull in `NETFILTER`, which stays off. `BRIDGE_IGMP_SNOOPING` and `INET_DIAG` come on by default.
- `kernel/fragments/hardening.config`: stack protector strong, FORTIFY, hardened usercopy, KASLR, init-on-alloc, zero-call-used-regs, slab freelist hardening, RWX, VMAP stack, PTI, retpoline, seccomp. **GCC plugins on**: RANDSTRUCT_FULL and STACKLEAK. The toolchain's gcc is dynamic (musl loader) with plugin headers; the kernel's host C++ plugins are built with `HOSTCXXFLAGS=-static-libstdc++ -static-libgcc` so cc1 can load them without a libstdc++.so.
- Lockdown, Yama, helpers, DMA (`hardening.config`):
  - `SECURITY_LOCKDOWN_LSM(_EARLY)` + `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`: confidentiality mode regardless of Secure Boot, so root loses `/dev/mem`-style access, MSR writes, ACPI table/method overrides, PCI BAR and ioperm access, kernel-side perf/tracing reads, debugfs, EFI variable writes, hibernation, unsigned kexec. Readable in `/sys/kernel/security/lockdown`.
  - `SECURITY_YAMA` and `CONFIG_LSM="lockdown,yama,integrity"`: `integrity` is IMA; dropping it from the list silently disables appraisal. Yama defaults to `ptrace_scope=1`; init sets `ptrace_scope=3` (see [init.md](init.md)).
  - `RANDOMIZE_KSTACK_OFFSET(_DEFAULT)`, `INIT_ON_FREE_DEFAULT_ON` (a few percent CPU on allocation-heavy paths), `PANIC_ON_OOPS` (cmdline has `panic=-1`: the machine reboots).
  - `STATIC_USERMODEHELPER` with an empty path: modprobe, request-key and a `core_pattern` pipe are refused. The image uses none (no modules, no keyutils, no core_pattern).
  - IOMMU: `INTEL_IOMMU` (default on), `AMD_IOMMU`, `IOMMU_DEFAULT_DMA_STRICT`, `EFI_DISABLE_PCI_DMA` (PCI DMA stays off until the kernel owns the IOMMU). Cost: about 100 KB of drivers that parse the firmware's DMAR/IVRS tables. Not exercised by `boot-test` (QEMU would need `intel-iommu` and a DMAR-aware setup); ponytail: config-only, add a q35 boot if hardware regressions appear.
- Attack surface of the NOS additions: MPLS forwarding is inert until `platform_labels` and per-interface `input` are set; multicast routing and PIM need CAP_NET_ADMIN to drive; `net/sched` actions have a history of use-after-free bugs, reachable only with CAP_NET_ADMIN (no user namespaces).
- `CONFIG_TMPFS_XATTR=y` (base): historical, from when the rootfs was a tmpfs; capabilities are now xattrs of the ext4 root (docs/disk.md).
- `kernel/forbidden.txt`: symbols that must stay off (`MODULES`, `BPF_SYSCALL`, `KEXEC`, `DEVMEM`, `IO_URING`, `KALLSYMS`, `PROC_KCORE`, `PROC_PAGE_MONITOR`, `VT`, `EFIVAR_FS`, `ACPI_TABLE_UPGRADE`, `CHECKPOINT_RESTORE`, `CROSS_MEMORY_ATTACH`, `COREDUMP`, `USER_NS`, `NET_NS`, `UTS_NS`, `IPC_NS`, `TIME_NS`, ...)
- Namespaces: `NAMESPACES` and `PID_NS` only, because `vm.memfd_noexec` (set by init, issue #3) is registered by `PID_NS`. `NAMESPACES` turns the other namespaces on by default, so `hardening.config` switches them off and `forbidden.txt` enforces it (`IPC_NS` also needs `SYSVIPC`, which is off).. Symbols tinyconfig leaves on are also written as `# CONFIG_X is not set` in the fragments. `PERF_EVENTS` cannot be forbidden: `arch/x86/Kconfig` selects it unconditionally in 6.12 (lockdown refuses kernel-side perf instead; issue #3 sets `kernel.perf_event_paranoid=2`).

## Audit (fails the build)
- Every `CONFIG_X=y` requested in a fragment must be `=y` in the final `.config`; every `# CONFIG_X is not set` must not be on; every forbidden symbol off. This caught `CONFIG_NEXTHOP` (nonexistent) and several tinyconfig defaults.
- Every `kernel.modules` and `kernel.features` symbol of `image/nos-manifest.json` must be `=y`, and the SBOM kernel at least `kernel.min_version`. Fragments stay hand-written; `test_modules` (`cls_u32`) is not built (NOS's end-to-end tests use a container host's kernel).

## Reproducibility
- Fixed build path, `KBUILD_BUILD_{TIMESTAMP,USER,HOST,VERSION}`, `LOCALVERSION=-nos`, prefix-map flags. `bzImage` is identical across rebuilds and across an image built via a Debian trixie instead of bookworm chain.

## Not done yet
- Real NIC drivers (add per hardware), persistent rootfs filesystems.

## RANDSTRUCT seed
- The kernel draws its struct-layout seed from `/dev/urandom`, so the first kernel build generates one under `<creds>/local/randstruct.seed` (gitignored, mode 0600) and later builds reuse it: same creds dir gives a reproducible `bzImage`, and a fresh creds dir (or deleting the file) gives a new layout.
- Keep the seed out of git and out of the image: whoever has it can compute the layout. A reproducibility check therefore needs both builds to share the creds dir. Release images should use their own secret seed.

## IMA appraisal
- `kernel/fragments/ima.config`: IMA appraisal only (no measurement, TPM or EVM). It needs xattrs, which ext4 on the disk image provides: the initramfs xattr patch is not needed. A self-signed cert cannot enter the `.ima` keyring (`ENOKEY`), hence a throwaway CA built in as `SYSTEM_TRUSTED_KEYS` and a signing cert signed by it loaded from `/etc/keys/x509_ima.der`. The policy is loaded by init (`docs/init.md`), one rule per write.
