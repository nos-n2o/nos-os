# SBOM updates

Renovate watches upstream releases for every component in `sbom/*.cdx.json` and opens one PR per bump. Dependabot cannot read CycloneDX or tarball URLs, hence Renovate. Nothing is ever auto-merged.

## How it works
- Each component carries `nos-os:datasource` + `nos-os:package` properties (where releases come from): `github-tags` (`owner/repo`), `custom.index` (an HTML directory listing such as `ftp.gnu.org/gnu/<name>/`) or `custom.kernel` (kernel.org `releases.json`). `nos-os:frozen` marks components that are not tracked (argp-standalone, bzip2, isl, pamtester) with the reason.
- `renovate.json`: a `jsonata` manager reads those properties; `packageRules` hold the version policy (gcc stays 14.x, linux 6.12.x, openssl 3.x, xz skips the backdoored 5.6.0/5.6.1, perl stable lines only). The builder base image digest (`docker/builder.Dockerfile` and the `BASE` default in the `Makefile`) is tracked too.
- `nos-build sbom-bump <name> <version>` is Renovate's post-upgrade task: it rewrites version, purl, bom-ref and URL, downloads the tarball and writes the new SHA-256. It also fetches the new signature and refuses the bump unless it verifies against the pinned key (`nos-os:sig-key`, `sbom/keys/`); a release signed by a new key needs that key reviewed and added first.
- `.github/workflows/renovate.yml` runs it weekly (and on demand) with the repo secret `RENOVATE_TOKEN`.

## Run it locally
- `nos-build sbom-update` lists available updates (`out/sbom-updates.txt`), no token needed. `export GITHUB_COM_TOKEN=$(gh auth token)` to include GitHub-hosted components and avoid rate limits.
- `nos-build sbom-update --apply` (or `--apply --only gcc`) applies them to the working tree; review `git diff`.

## Reviewing a bump
- A bump changes reproducibility hashes and nothing builds on the PR (1-2 h): run `nos-build all` and `nos-build boot-test`, then update the hash tables in `README.md` and `docs/`.
- Toolchain bumps are labelled `toolchain-rebuild`: everything downstream rebuilds.
- Local runs read tracked files (`git ls-files`): new config files must be `git add`ed first.

## Add or change a component
- Add the SBOM entry plus its `nos-os:datasource`/`nos-os:package` (or `nos-os:frozen`).

- Optional `nos-os:mirror` / `nos-os:sig-mirror`: fallback URLs for the tarball and its signature, tried only when the primary download fails (busybox: GitHub runners cannot reach busybox.net; musl: musl.libc.org is flaky; so Debian's `.orig` tarball and `.asc` are used). The SHA-256 and the signature check against the pinned key are unchanged. `sbom-bump` rewrites them with the version.
