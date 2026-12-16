//! nos-build: host-side build driver. Orchestrates from outside the containers; nothing of it goes into an image.
mod boot;
mod container;
mod dev;
mod release;
mod registry;
mod disk;
mod sb;
mod sign;
mod nos;
mod manifest;
mod bootest;
mod buildenv;
mod docker;
mod fetch;
mod verify;
mod image;
mod recipes;
mod rust;
mod sbom;
mod toolchain;
mod ui;

use sbom::Res;

const USAGE: &str = "usage: nos-build <command> [options] [-v]   (run from the repo root; -v streams the full build output)
  all         [--out D] [--creds C]            toolchain to kernel + GRUB, in order; images (disk, container) and tests are separate
  builder                                      the Debian bootstrap image
  toolchain   [--out D]                        musl GCC (builds the builder first)
  verify      [--out D]                        compile static C/C++ with the toolchain, check no dynamic deps
  buildenv    [--out D] [--only \"a b\"]         pass A, in the Debian builder (builds the builder first)
  buildenv-b  [--out D] [--bout D]             pass B, in a FROM scratch image
  image       [--out D] [--bout D]             the shipped nos-os-buildenv image
  kernel | grub [--out D] [--creds C]            offline in nos-os-buildenv, into <out>/boot (grub embeds the boot signing key)
  boot        [--out D] [--creds C]            kernel + grub + SHA256SUMS
  disk        --nos|--dev [--out D] [--creds C]  GPT disk image: signed ESP, dm-verity ext4 root, persistent ext4 data (needs boot, nos)
  container   [--dev] [--out D]                the same tree as a container image archive (docs/container.md; no keys, no creds; needs nos)
  container-test [--out D]                     load the prod archive and check it under the documented run contract (host docker)
  publish     [--out D] [--dry-run]            owner only: upload the build image made from <out>'s tars as a GitHub release asset, write docker/buildenv.lock
  pull        [--check]                        download the published build image (docker/buildenv.lock) and load it; --check: only that the lock is current
  nos-src     [--ref R] [--branch B] [--dest D]  check out NOS from GitHub (R, else branch B if it has one, else its default) into the new dir D (../nos); prints the commit
  keygen      --release --creds C              make the release keys + RANDSTRUCT seed (refuses an existing dir; keep it offline); docs/disk.md
  boot-test   --nos|--dev [--out D] [--creds C]  QEMU/OVMF boot, login, persistence, tamper tests on the disk image (needs host qemu, OVMF, mtools, ...)
  release     vX.Y.Z --creds C [--src URL|DIR] [--out D]  build, test (NOS e2e suite included) and write <out>/release/vX.Y.Z; docs/release.md
              --tested DIR: only sign what CI's jobs built and tested there; vX.Y.Z --check NOSDIR: refuse early, build nothing
  rust        [--out D] [--upto V]              Rust compiler chain (in progress: mrustc -> rustc 1.90.0); docs/rust.md
  nos         [--dev] [--out D] [--src ../nos]   build NOS offline with the image's Rust, as its packaging/manifest.json says (vendored on the host)
  rust-smoke  [--out D]                        offline aws-lc-rs crate build with the image's rustc (vendored on the host)
  kernel-smoke                                 kernel host tools build inside the shipped image
  repro                                        toolchain built under bookworm and trixie: hashes must match
  sbom-update [--apply] [--only NAME]          list (or apply) newer upstream releases of the SBOM components
  fetch [sbom [dir]] | sbom-bump <name> <version>   fetch checks hash and upstream signature
  verify-sbom                                  fetch and check every component of every SBOM (hash + signature)
--nos: the prod image. --dev: prod plus the dev overlay (shell, root ssh, debugging and test tools); never a release.
--release (kernel|grub|boot|disk): sign with release keys only (made by keygen, never created by a build); needs an explicit --creds other than image/;
  disk needs --nos. --release container: same tree checks, no keys. Not for all or boot-test. --dev --release is refused.
--rekey (kernel|grub|boot|all|disk): drop <creds>/local/sign first, so new signing keys are made; kernel, grub and disk must then all be rebuilt.
Defaults: --out out, --creds image. --base/--suite override the builder image pinned in docker/builder.Dockerfile.";

fn opt<'a>(a: &'a [String], k: &str) -> Option<&'a str> {
    a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).map(String::as_str)
}

/// Fetch and check (hash and signature) every component of every SBOM.
fn verify_sbom() -> Res<()> {
    for f in ["toolchain", "buildenv", "boot", "rootfs", "rust", "dev"] {
        fetch::fetch(&format!("sbom/{f}.cdx.json"), "cache")?;
    }
    Ok(())
}

fn dispatch(a: &[String]) -> Res<()> {
    let out = opt(a, "--out").unwrap_or("out");
    let dev = a.iter().any(|x| x == "--dev");
    let nos = a.iter().any(|x| x == "--nos");
    let bout = opt(a, "--bout").map(String::from).unwrap_or(format!("{out}/passB"));
    let creds = opt(a, "--creds").unwrap_or("image");
    let release = a.iter().any(|x| x == "--release");
    let (base, suite) = (opt(a, "--base"), opt(a, "--suite"));
    let boot_dir = format!("{out}/boot");
    if matches!(a[0].as_str(), "disk" | "boot-test") && nos == dev {
        return Err(format!("{} needs exactly one of --nos (prod) or --dev", a[0]).into());
    }
    if release && dev {
        return Err("--dev --release: a dev image is never a release".into());
    }
    if release && a[0] != "container" {
        let cmd = a[0].as_str();
        if !matches!(cmd, "kernel" | "grub" | "boot" | "disk" | "keygen") {
            return Err(format!("--release is not for `{cmd}` (boot-test needs the private keys online; all builds a bring-up disk)").into());
        }
        sign::release_creds(opt(a, "--creds"))?;
        if a.iter().any(|x| x == "--rekey") {
            return Err("--release refuses --rekey".into());
        }
    } else if a[0] == "keygen" {
        return Err("keygen needs --release (dev keys are made on first use)".into());
    }
    if a.iter().any(|x| x == "--rekey") {
        let _ = std::fs::remove_dir_all(format!("{creds}/local/sign")); // new boot (gpg) and IMA keys: rebuild boot, then disk
    }
    match a[0].as_str() {
        "keygen" => sign::keygen_release(creds),
        "fetch" => fetch::fetch(a.get(1).map_or("sbom/toolchain.cdx.json", |s| s), a.get(2).map_or("cache", |s| s)),
        "verify-sbom" => verify_sbom(),
        "sbom-bump" => fetch::bump(a.get(1).ok_or(USAGE)?, a.get(2).ok_or(USAGE)?),
        "sbom-update" => image::sbom_update(out, a.iter().any(|x| x == "--apply"), opt(a, "--only")),
        "rust" => rust::bootstrap(out, base, suite, opt(a, "--upto")),
        "all" => image::all(out, base, suite, creds),
        "builder" => image::builder(base, suite),
        "toolchain" => image::builder(base, suite).and_then(|_| toolchain::build(out)),
        "verify" => toolchain::verify(out),
        "buildenv" => {
            image::builder(base, suite)?;
            buildenv::build(&buildenv::Opts {
                image: "nos-os-builder".into(),
                toolchain: format!("{out}/toolchain.tar.zst"),
                out: out.into(),
                boot: None,
                only: opt(a, "--only").map(|v| v.split_whitespace().map(String::from).collect()).unwrap_or_default(),
            })
        }
        "buildenv-b" => image::buildenv_b(out, &bout),
        "image" => image::image(out, &bout),
        "kernel" => boot::kernel(&boot_dir, creds, release),
        "grub" => boot::grub(&boot_dir, creds, release),
        "boot" => image::boot(out, creds, release),
        "disk" => disk::build(out, creds, &nos::work(out, dev), creds, None, release, false, dev),
        "container" => container::build(out, &nos::work(out, dev), release, dev),
        "container-test" => container::test(out, &nos::work(out, false)),
        "boot-test" => bootest::run_test(&boot_dir, &nos::work(out, dev), creds, dev),
        "release" => match opt(a, "--check") {
            Some(nos_src) => release::check(a.get(1).ok_or(USAGE)?, nos_src),
            None => release::release(a.get(1).ok_or(USAGE)?, opt(a, "--creds"), opt(a, "--src"), out, opt(a, "--tested")),
        },
        "kernel-smoke" => boot::smoke(),
        "rust-smoke" => rust::smoke(out),
        "publish" => registry::publish(out, a.iter().any(|x| x == "--dry-run")),
        "pull" => registry::pull(a.iter().any(|x| x == "--check")),
        "nos-src" => {
            let given = |k| opt(a, k).filter(|v| !v.is_empty()); // CI passes unset inputs as ""
            println!("{}", nos::source(release::NOS_URL, given("--dest").unwrap_or("../nos"), given("--ref"), given("--branch"))?);
            Ok(())
        }
        "nos" => nos::build(out, opt(a, "--src").unwrap_or("../nos"), dev),
        "repro" => image::repro(base, suite),
        _ => Err(USAGE.into()),
    }
}

fn main() {
    // ssh asks this binary for the password (SSH_ASKPASS) in boot-test, so no helper script is needed.
    if let Ok(pw) = std::env::var("NOS_ASKPASS_PW") {
        println!("{pw}");
        return;
    }
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let verbose = a.iter().any(|x| x == "-v" || x == "--verbose") || std::env::var_os("NOS_BUILD_VERBOSE").is_some();
    a.retain(|x| x != "-v" && x != "--verbose");
    if a.is_empty() {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    // Build commands log to <out>/nos-build-<cmd>.log and print one line per step; fetch/sbom-bump print directly.
    if !matches!(a[0].as_str(), "fetch" | "sbom-bump" | "nos-src") {
        let dir = opt(&a, "--out").unwrap_or("out");
        ui::init(verbose, &format!("{dir}/nos-build-{}.log", a[0]));
    }
    let r = dispatch(&a);
    if r.is_ok() {
        ui::end();
    }
    if let Err(e) = r {
        ui::fail();
        eprintln!("nos-build: {e}");
        std::process::exit(1);
    }
}
