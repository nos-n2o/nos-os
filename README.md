# nos-os

The operating system image that [NOS](../nos) (a network OS written in Rust) runs on.

A Linux image built from scratch with two goals:

- **Safety** — hardened kernel and userland defaults, least privilege, verifiable builds.
- **Minimal code surface** — ship only what NOS needs to run; everything else is absent, not disabled.

## Status

Reproducible musl GCC toolchain, a `FROM scratch` kernel build environment, and the kernel (`bzImage`, EFI stub) plus GRUB (`grubx64.efi`) build offline from SBOMs. Not yet: rootfs, init, disk image, boot test. See `CLAUDE.md` and `docs/`.

## Workflow

Work is issue-driven via the `/issue` Claude Code command (planner and implementer agents in `.claude/`).
