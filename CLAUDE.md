# nos-os — the OS image NOS runs on

A Linux image built from scratch to host [NOS](../nos), a network operating system written in Rust (one process per daemon, mTLS over Unix sockets, supervised by `nos-watchdogd`). This repo owns everything below NOS: kernel, init, rootfs, build, image signing.

## Principles

- **Safety first, smallest surface.** Every kernel option, package, binary, setuid bit, listening socket and writable path must justify itself. Default is absent.
- **Reproducible and verifiable.** Same inputs → same image; pin and hash every upstream input.
- **No shell, no package manager, no compiler in the runtime image** unless an issue explicitly argues for it. Exception, temporary: the bring-up rootfs ships bash for the serial/ssh login until `nos` is the login program. NOS's runtime image already has no `ip`/`iproute2`.
- Document what the image *removes* as carefully as what it adds (`docs/`).
- Mark deliberate corner-cuts with `ponytail:` comments naming the ceiling.

## Layout
- `sbom/*.cdx.json` are the only lists of what gets built (toolchain, buildenv, boot, rootfs). `src/` (Rust) drives every stage; per-component flags are in `src/recipes.rs`.
- Chain (all `nos-build <command>`, run from the repo root): `toolchain` -> `buildenv` (pass A) -> `buildenv-b` (pass B, FROM scratch) -> `image` -> `boot` (kernel, grub) -> `disk` (GPT: signed ESP, dm-verity root, data) -> `boot-test` (host: QEMU/OVMF). Details in `docs/toolchain.md`, `docs/buildenv.md`, `docs/kernel.md`, `docs/boot.md`, `docs/init.md`, `docs/rootfs.md`.
- Credentials (ssh keys, root hash) are build inputs under `image/` / `image/local/` (gitignored), never committed. The bring-up serial shell and root ssh are temporary: `nos` becomes the login program.
- Each SBOM component has `nos-os:datasource`/`nos-os:package` (or `nos-os:frozen`) properties that Renovate reads (`renovate.json`, `docs/sbom-updates.md`); `nos-build sbom-update` checks locally, `nos-build sbom-bump` rewrites version/URL/hash. New component: add those properties.
- `nos-build` (this repo's one Rust binary: `src/`, vendored deps in `vendor/`, `cargo build --release`) is the whole build and the only entry point: no Makefile, no bash/shell scripts. It orchestrates from outside the containers (`docker exec` argv, nothing copied in) and is never part of an image. Every stage must keep the artifact hashes (docs/boot.md, README). Output is terse (log in `out/nos-build-*.log`, `-v` streams). Plan: docs/rust.md.
- Every SBOM component needs `nos-os:sig`/`nos-os:sums` + `nos-os:sig-key` (key in `sbom/keys/`) or `nos-os:unsigned` + reason; `nos-build fetch`/`verify-sbom` enforce it (src/verify.rs).
- Build helpers that run during a build must be linked statically (`--static`); builder detection leaking into binaries breaks reproducibility, so pin it in the recipe.

## Status and next steps (keep in sync with README.md)
- Done and booted under QEMU/OVMF: toolchain, buildenv (pass A/B), kernel, GRUB, init, OpenSSH, serial login. All artifacts reproducible across Debian bookworm/trixie bootstraps, except the NOS disk image until NOS stops baking its build time (docs/rust.md).
- Also done: disk image (verity root, persistent data, no initramfs) and GRUB signature enforcement (key under `<creds>/local/sign/`, gitignored).
- Also done: ssh login of NOS users on NOS images (Linux-PAM + `pam_nos.so` + `nos-sshd`, per-role uids, NOS's `nos-nscd` for musl); NOS images have no bash and no root ssh (the default image keeps them for bring-up). `nos-restd` runs.
- Also done: the NOS image is generated from NOS's `packaging/manifest.json` (reviewed byte copy `image/nos-manifest.json`: binaries, capabilities, ids, directories, init's service, sysctls, kernel symbols; issue #14). Never edit the copy by hand: copy it from the NOS source after reviewing the diff (docs/rootfs.md).
- Also done: IMA per-binary signatures and Secure Boot (cert enrolled only in the QEMU test; real hardware enrollment is manual).
- Also done: release builds (`nos-build keygen --release`, `--release` on kernel/grub/boot/disk): `KIND` marker in `<creds>/local/sign/` keeps release and dev keys apart, release builds never create keys, `boot::stage()` refuses a non-NOS tree (docs/disk.md).
- Also done: upstream signature checks (issue #1; six components are unsigned upstream and listed).
- Also done: anti-rollback epoch (`nos.epoch=` on the signed cmdline vs `/var/lib/nos/epoch`, from the committed `image/epoch`, bumped by hand; `--release` records it in `<creds>/local/epoch`; TPM counter later).
- Not done: installer.
- `README.md` is the human-readable overview and must be updated whenever a layer, command, hash or decision changes; `docs/*.md` has one page per layer.

## Agent tooling requirements

Every agent (main session and subagents) MUST use `rtk` for shell commands (subagents don't inherit the global CLAUDE.md). If a `.codegraph/` index exists, use CodeGraph (`codegraph explore "<query>"`) before grep/find/Read; none exists yet, so plain search is fine.

Tracked Claude tooling in `.claude/`:
- `.claude/commands/issue.md` — the `/issue` workflow (GitHub repo `nos-n2o/nos-os`).
- `.claude/agents/issue-planner.md`, `issue-implementer.md` — workflow agents.
- Machine-local files stay untracked: `.claude/settings.local.json`, `.claude/worktrees/`.

## Conventions

- Docs under `docs/`: bullets, tables only for tabular data, how-to focus.
- Default branch is `main`. Never merge or close issues without the owner.

<!-- rtk-instructions v2 -->
# Command output

Command output here is condensed to save tokens, keeping every signal and
dropping costly noise. Treat it as the complete result: run commands
normally, and batch related commands into one call to avoid extra turns.
Truncated results state their recovery path in their own output. Re-run a
command as `rtk proxy <cmd>` only when its result is unusable: empty when
output was clearly expected, contradicting its exit code, or garbled.
<!-- /rtk-instructions -->
