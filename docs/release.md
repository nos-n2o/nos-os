# Releases

A release is built, tested and signed by GitHub Actions on a `v*` tag (`.github/workflows/release.yml`) and left as a **draft** that the owner publishes. The same code runs locally (`nos-build release`). Nothing is ever published without the owner.

## Release with CI (owner)
1. Bump `image/epoch` and merge, if the release is security-relevant (docs/init.md). It must be at least the `image/epoch` of every earlier `v*` tag.
2. Tag `vX.Y.Z` in `nos` first, then in this repo, and push both tags. The `nos` tag's `packaging/manifest.json` and Rust version must match this tree.
3. After about 2 hours of tests, `sign` waits for approval of the environment `release`. Check that the run is for the tag and commit you expect, then approve (within 30 days).
4. A flaky e2e group: "Re-run failed jobs". `release.json` records the run URL and attempt (`tested_in`).
5. Check the draft: download the assets, `gpg --import pub.gpg`, `gpg --verify SHA256SUMS.sig SHA256SUMS && sha256sum -c SHA256SUMS`. `pub.gpg` must be the committed `image/release/pub.gpg`.
6. First release only: rebuild locally with the backup keys and compare the hashes (CI trusts the maintainer-built build image, docs/ci.md).
7. Publish the draft.

| Job | What | Secrets, write access |
|---|---|---|
| `check` | tag form, same tag in `nos`, its rustc and manifest against this tree, epoch floor, public keys committed | none |
| `prod` | `nos`, `boot` (throwaway dev keys), `boot-test --nos`, `container --release`, `container-test`; uploads the NOS work dir and the container archive | none |
| `dev` | the dev container (`images.yml`) | none |
| `harness`, `e2e` | `nos-e2e` from the tag, then every group of `nos-e2e groups`, one runner each | none |
| `sign` | checks the upload's SHA-256, `release --tested`, creates the draft | environment `release`: keys, `contents: write` |

- No NOS code runs on the signing host: NOS binaries are copied into the images and boot only inside the smoke test's VM. Kernel and GRUB are built there, so the RANDSTRUCT seed and the keys never leave that job.
- A pull request that touches `release.yml`, `src/release.rs` or `src/bootest.rs` runs the whole workflow as a dry run: throwaway keys, no environment, no secret, no draft, local tags only.
- Nothing technical stops a tool that holds the owner account's token (agent sessions included) from approving the deployment or editing these settings. Accepted by the owner (issue #24).

## Set up once (owner)
Do all of it before the first `v*` tag: a run naming a missing environment creates it **unprotected** (it then fails, having no secret).

### Environment `release`
```sh
gh api -X PUT repos/nos-n2o/nos-os/environments/release --input - <<EOF
{"reviewers":[{"type":"User","id":$(gh api user --jq .id)}],"prevent_self_review":false,
 "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
EOF
gh api -X POST repos/nos-n2o/nos-os/environments/release/deployment-branch-policies -f name='v*' -f type=tag
```
- Then in Settings > Environments > `release`: untick "Allow administrators to bypass configured protection rules".
- "Prevent self-review" stays off: there is one account.

### Rulesets and releases
```sh
# v* tags: only admins create, move or delete them (actor 5 = the repository admin role)
gh api -X POST repos/nos-n2o/nos-os/rulesets --input - <<'EOF'
{"name":"release tags","target":"tag","enforcement":"active",
 "conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}},
 "rules":[{"type":"creation"},{"type":"update"},{"type":"deletion"}],
 "bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}
EOF
# main: changes by pull request, no force push, no deletion
gh api -X POST repos/nos-n2o/nos-os/rulesets --input - <<'EOF'
{"name":"main","target":"branch","enforcement":"active",
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},
  {"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":false,
   "require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false}}]}
EOF
```
- Recommended: Settings > General > Releases > "Enable release immutability".

### Keys
On an offline or trusted host, with `<dir>` outside the repo:
```sh
nos-build keygen --release --creds <dir>
gpgconf --homedir <dir>/local/sign --kill all
# backup first (a secret cannot be read back), to two offline places
tar -C <dir> -c local | gpg -c --cipher-algo AES256 > nos-os-release-keys.tar.gpg
# the secret of the environment (not a repository secret); limit 48 KB
tar -C <dir> --zstd -c --exclude=local/sign/pub --exclude=local/sign/openpgp-revocs.d --exclude='S.*' --exclude='*.lock' --exclude='.#*' \
  local/sign local/randstruct.seed | base64 -w0 | gh secret set NOS_RELEASE_KEYS --env release -R nos-n2o/nos-os
```
Then commit the three public files through a pull request:
```sh
mkdir -p image/release
cp <dir>/local/sign/pub.gpg <dir>/local/sign/sb/sb.crt <dir>/local/sign/ima.pem image/release/
```
- A release is refused if the keys do not match `image/release/`.
- `sign` unpacks the secret into `$RUNNER_TEMP` (mode 0700, outside the checkout) and deletes it after signing, also on failure.

## Release locally
`nos-build release vX.Y.Z --creds <release keys> [--src <nos URL or checkout>] [--out out]` (`src/release.rs`) builds, tests and writes one release. It stops at the first failure and writes nothing then. It never tags, pushes or publishes.

- `--tested <dir>`: only the signing half, on `<dir>/nos`, `<dir>/container/nos-container.tar` and `<dir>/tested.json` (`nos_os_commit`, `nos_commit`, `steps`), which must match `HEAD` and the `nos` tag. CI's `sign` job uses it; the three public files must be committed.
- `vX.Y.Z --check <nos checkout>`: only the checks of CI's `check` job; builds nothing.

### Before
1. Bump `image/epoch` and commit, if needed (above).
2. Tag `vX.Y.Z` in `nos` and in this repo, with all earlier `v*` tags fetched. Tags need not be signed: the commit hashes are recorded, so a moved tag shows only afterwards.
3. Release keys once (above).
4. Build the build image (`nos-build all`, `rust`, `image`): `<out>/toolchain.tar.sha256` and `<out>/rust.tar.sha256` must be there, they are recorded.

### Host
- Docker, KVM, QEMU, OVMF, `mtools`, `sgdisk`, `mkpasswd`, `ssh`, `curl`, `gpg`, rustup with the toolchain of the tag's `rust-toolchain.toml` (it must be the rustc of `sbom/rust.cdx.json`).
- Network: the `nos` clone, `cargo vendor`, the e2e helper images.
- The `nos` e2e kernel modules (nos `docs/architecture/e2e-harness.md`); the preflight runs `sudo modprobe`.
- No other nos e2e lab at the same time (the release uses lab slot 0 without the lock).
- The release private keys are on this host while code from the tag runs (CI separates the two).
- About 4 to 5 hours.

## Steps
| Step | What |
|---|---|
| preflight | version form, clean tree, `HEAD` tagged, epoch floor, `out/release/vX.Y.Z` absent, release keys (matching `image/release/`), build image, host tools |
| sources | `git clone --depth 1 --branch vX.Y.Z` of nos, rustc check, `verify-sbom` |
| build | NOS prod and dev; kernel and GRUB with throwaway dev keys |
| `boot-test --nos` | on the prod binaries, the ones shipped |
| prod container, `container-test` | it holds no key material: this exact archive is released |
| dev container, e2e | the tag's `e2e-preflight.sh`, then every group of `nos-e2e groups`; a failed group is retried once and `release.json` says so |
| release build | kernel and GRUB with the release keys, `disk --nos --release` |
| signed disk smoke | a copy of the image, Secure Boot enrolled with the release certificate: serial login, configuration, ssh, reboot |
| write | tree and `HEAD` checked again, then `out/release/.vX.Y.Z.partial/` renamed to `out/release/vX.Y.Z/` |

## Output
- `nos-os-vX.Y.Z.img`, `nos-os-vX.Y.Z-container.tar`: prod only.
- `pub.gpg` (verifies `SHA256SUMS.sig`), `sb.crt` (the Secure Boot certificate to enroll).
- `release.json`: both commits, the nos source, rustc, toolchain and rust tar hashes, build image id, epoch, verity root hash, each step (locally with its duration), in CI the run it was tested in.
- `SHA256SUMS`, `SHA256SUMS.sig` (release boot gpg key): `gpg --verify SHA256SUMS.sig SHA256SUMS && sha256sum -c SHA256SUMS`.

## After a local failure
- The work dir `${XDG_CACHE_HOME:-~/.cache}/nos-os-release/vX.Y.Z/` is kept (clones, builds, test keys); the log is `<out>/nos-build-release.log`.
- Run the same command again: it starts over. Delete the work dir to reclaim the space.
- A release that exists is never overwritten. In CI, the owner deletes a bad draft by hand before running again.
