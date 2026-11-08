//! nos-build: host-side build driver. Orchestrates from outside the containers; nothing of it goes into an image.
mod boot;
mod bootest;
mod buildenv;
mod docker;
mod fetch;
mod image;
mod recipes;
mod sbom;
mod toolchain;
mod ui;

use sbom::Res;

const USAGE: &str = "usage: nos-build <command> [options] [-v]
  all         --out D --base B --suite S [--creds C]   whole build (everything below, in order)
  builder     --base B --suite S
  toolchain   --out D [--base B --suite S]             fetch + musl GCC; verify --out D checks it
  buildenv    --toolchain F --out D [--base B --suite S] [--image I --boot DIR] [--only \"a b\"]
  buildenv-b  --out D [--bout D]                       pass B in a FROM scratch image
  image       --out D [--bout D]                       the shipped nos-os-buildenv image
  kernel | grub | initramfs --out D [--creds C]        offline in nos-os-buildenv
  boot-sums   --out D                                  SHA256SUMS of the boot artifacts
  boot-test   --out D                                  QEMU/OVMF boot and login test (host)
  sbom-updates --report R --out D [--apply] [--only N]
  kernel-smoke | repro --base B --suite S | fetch [sbom [dir]] | sbom-bump <name> <version>";

fn opt<'a>(a: &'a [String], k: &str) -> Option<&'a str> {
    a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).map(String::as_str)
}

fn req<'a>(a: &'a [String], k: &str) -> Res<&'a str> {
    opt(a, k).ok_or_else(|| format!("missing {k}\n{USAGE}").into())
}

/// Rebuild the builder image when --base/--suite are given (docker's layer cache makes it a no-op when unchanged).
fn builder(a: &[String]) -> Res<()> {
    match (opt(a, "--base"), opt(a, "--suite")) {
        (Some(b), Some(s)) => image::builder(b, s),
        _ => Ok(()),
    }
}

fn dispatch(a: &[String]) -> Res<()> {
    let out = opt(a, "--out").unwrap_or("out");
    let bout = opt(a, "--bout").map(String::from).unwrap_or(format!("{out}/passB"));
    let creds = opt(a, "--creds").unwrap_or("image");
    match a[0].as_str() {
        "fetch" => fetch::fetch(a.get(1).map_or("sbom/toolchain.cdx.json", |s| s), a.get(2).map_or("cache", |s| s)),
        "sbom-bump" => fetch::bump(a.get(1).ok_or(USAGE)?, a.get(2).ok_or(USAGE)?),
        "sbom-updates" => fetch::updates(req(a, "--report")?, out, a.iter().any(|x| x == "--apply"), opt(a, "--only")),
        "all" => image::all(out, req(a, "--base")?, req(a, "--suite")?, creds),
        "builder" => image::builder(req(a, "--base")?, req(a, "--suite")?),
        "toolchain" => builder(a).and_then(|_| toolchain::build(out)),
        "verify" => toolchain::verify(out),
        "buildenv" => {
            builder(a)?;
            buildenv::build(&buildenv::Opts {
                image: opt(a, "--image").unwrap_or("nos-os-builder").into(),
                toolchain: req(a, "--toolchain")?.into(),
                out: out.into(),
                boot: opt(a, "--boot").map(String::from),
                only: opt(a, "--only").map(|v| v.split_whitespace().map(String::from).collect()).unwrap_or_default(),
            })
        }
        "buildenv-b" => image::buildenv_b(out, &bout),
        "image" => image::image(out, &bout),
        "kernel" => boot::kernel(out),
        "grub" => boot::grub(out),
        "initramfs" => boot::initramfs(out, creds),
        "boot-sums" => image::boot_sums(out),
        "boot-test" => bootest::run_test(out),
        "kernel-smoke" => boot::smoke(),
        "repro" => image::repro(req(a, "--base")?, req(a, "--suite")?),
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
    if !matches!(a[0].as_str(), "fetch" | "sbom-bump" | "sbom-updates") {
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
