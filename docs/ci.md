# CI and the published images

CI never builds the toolchain, the buildenv or Rust (hours, more than a hosted runner has): it loads the published `nos-os-buildenv`. The `ci` and `images` workflows never boot an image and have no secrets; only `release` does both ([release.md](release.md)).

## Get the build image instead of building it
- `cargo build --release && target/release/nos-build pull`: downloads the release asset named in `docker/buildenv.lock`, checks its SHA-256, `docker load`s `nos-os-buildenv`.
- `nos-build pull --check`: only checks that the lock matches the tree (no network, no docker).
- After `pull`: `boot`, `nos`, `disk`, `container` work. `release` and `publish` still need the local `toolchain` and `rust` outputs.

## Publish the build image (owner, by hand)
1. `nos-build toolchain`, `buildenv`, `buildenv-b`, `rust` must have run with this tree (`--out <D>`).
2. Commit and push; the tree must be clean.
3. `nos-build publish --out <D>`: checks the three tars against their `.sha256`, rebuilds `nos-os-buildenv` from them, saves that one image, creates the GitHub release `buildenv-<inputs hash>` and writes `docker/buildenv.lock`.
4. Commit `docker/buildenv.lock`.

- Needs: `docker` (28+, for `docker save --platform`), `zstd`, `gh` logged in with write access. The asset is about 350 MiB.
- `--dry-run`: everything but the upload, to test `pull`. Do not commit its lock.
- Redo it when one of these changes (CI's `pull --check` fails until then, Renovate PRs included): `sbom/{toolchain,buildenv,rust}.cdx.json`, `docker/{builder,rustboot,buildenv}.Dockerfile`, `src/{toolchain,buildenv,rust,recipes,image}.rs`. A comment-only edit counts.
- Trust: CI runs an image built on the publisher's machine. The tar hashes in the lock and the release notes are reproducible, so anyone can rebuild and compare.
- If `publish` fails the `rustc --version` check with a `librustc_driver-<hash>` that is not the staged one, BuildKit served a stale context (it caches the local context by directory name and keeps files of equal path, size and mtime; the staged files all have mtime 1970): `docker builder prune --filter type=source.local`, then `publish` again.

## What runs
| Workflow, job | When | Does |
|---|---|---|
| `ci` / `test` | PR, push to `main`, manual | `cargo build --release`, `cargo test`, `pull --check` |
| `ci` / `images` | same | `pull`, `nos-src`, `boot` (throwaway keys), `nos`, `nos --dev`, `disk --nos`, `container`, `container --dev` |
| `ci` / `dev-image` + `publish-dev` | manual, `publish_dev` ticked, on `main` | dev container built without cache (`images`), uploaded as prerelease `dev-<nos-os sha>-<nos sha>` |
| `images` | called by another workflow, or manual | dev container, artifact `nos.tar.zst` (kept 7 days) |
| `release` | push of a `v*` tag; dry run on a PR touching the release path | tests, boots, signs, draft release ([release.md](release.md)) |

- A NOS whose `packaging/manifest.json` differs from `image/nos-manifest.json` fails the prod steps; `--dev` only warns.
- Hashes of kernel, GRUB and disk differ from run to run (new keys and RANDSTRUCT seed each time).
- In `ci`, only `publish-dev` has a write token, and it builds nothing. Whoever can dispatch workflows (write access) can start it.
- In `release`, only `sign` has a write token and the keys (protected environment, owner approval).
- The dev image has a shell and debugging tools: **not for production**. No disk images are published (a dev disk embeds login keys).

## Which NOS is built
- `nos-build nos-src [--ref R] [--branch B] [--dest D]`: fetches `github.com/nos-n2o/nos` (fixed URL) into a new directory and prints the commit.
- `R` (branch, tag, commit, `refs/pull/N/head`) if given; else the branch `B` if NOS has one; else NOS's default branch.
- CI passes the PR's branch name as `B`: give a nos-os branch the name of a NOS branch to build them together. Manual run: `nos_ref` overrides.

## Call it from NOS
```yaml
jobs:
  image:
    uses: nos-n2o/nos-os/.github/workflows/images.yml@<nos-os commit>
    with:
      nos_os_ref: <the same commit>
      nos_ref: ${{ github.event.pull_request.head.sha }}
```
- Pass `nos_ref` as above: a fork's branch name does not exist in `nos-n2o/nos`, so the default branch would be built.
- Then `actions/download-artifact` (`name: nos.tar.zst`) and `zstd -dc nos.tar.zst | docker load` give `nos:local` (`NOS_E2E_IMAGE=nos:local`).

## Prod container until the first release
- `nos-build pull`, `nos-build nos --src <nos>`, `nos-build container` ([container.md](container.md)).
