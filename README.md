# nos-os

The operating system image that [NOS](../nos) (a network OS written in Rust) runs on.

A Linux image built from scratch with two goals:

- **Safety** — hardened kernel and userland defaults, least privilege, verifiable builds.
- **Minimal code surface** — ship only what NOS needs to run; everything else is absent, not disabled.

## Status

Bootstrapping: no build system yet. See `CLAUDE.md` for project rules and the issue workflow.

## Workflow

Work is issue-driven via the `/issue` Claude Code command (planner and implementer agents in `.claude/`).
