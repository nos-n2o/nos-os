# nos-os — the OS image NOS runs on

A Linux image built from scratch to host [NOS](../nos), a network operating system written in Rust (one process per daemon, mTLS over Unix sockets, supervised by `nos-watchdogd`). This repo owns everything below NOS: kernel, init, rootfs, build, image signing.

## Principles

- **Safety first, smallest surface.** Every kernel option, package, binary, setuid bit, listening socket and writable path must justify itself. Default is absent.
- **Reproducible and verifiable.** Same inputs → same image; pin and hash every upstream input.
- **No shell, no package manager, no compiler in the runtime image** unless an issue explicitly argues for it. NOS's runtime image already has no `ip`/`iproute2`.
- Document what the image *removes* as carefully as what it adds (`docs/`).
- Mark deliberate corner-cuts with `ponytail:` comments naming the ceiling.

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
