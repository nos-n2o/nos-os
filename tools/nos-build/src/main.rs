//! nos-build: host-side build driver. Orchestrates from outside the containers; nothing of it goes into an image.
mod boot;
mod buildenv;
mod docker;
mod fetch;
mod recipes;
mod sbom;
mod toolchain;
mod ui;

/// buildenv --toolchain F --out DIR [--image I] [--boot DIR] [--only "a b"]
fn buildenv_cmd(a: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let mut o = buildenv::Opts { image: "nos-os-builder".into(), toolchain: String::new(), out: "out".into(), boot: None, only: vec![] };
    for kv in a.chunks(2) {
        match kv {
            ["--toolchain", v] => o.toolchain = v.to_string(),
            ["--out", v] => o.out = v.to_string(),
            ["--image", v] => o.image = v.to_string(),
            ["--boot", v] => o.boot = Some(v.to_string()),
            ["--only", v] => o.only = v.split_whitespace().map(String::from).collect(),
            _ => return Err(format!("bad buildenv option {kv:?}").into()),
        }
    }
    if o.toolchain.is_empty() {
        return Err("buildenv needs --toolchain".into());
    }
    buildenv::build(&o)
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let verbose = a.iter().any(|x| x == "-v" || x == "--verbose") || std::env::var_os("NOS_BUILD_VERBOSE").is_some();
    a.retain(|x| x != "-v" && x != "--verbose");
    // Build subcommands log to <out>/nos-build-<cmd>.log and print one line per step; fetch/sbom-bump print directly.
    if let (Some(cmd), Some(i)) = (a.first(), a.iter().position(|x| x == "--out")) {
        ui::init(verbose, &format!("{}/nos-build-{}.log", a[i + 1], cmd));
    } else if a.first().map(String::as_str) == Some("kernel-smoke") {
        ui::init(verbose, "out/nos-build-kernel-smoke.log");
    }
    let r = match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["fetch"] => fetch::fetch("sbom/toolchain.cdx.json", "cache"),
        ["fetch", sbom] => fetch::fetch(sbom, "cache"),
        ["fetch", sbom, dir] => fetch::fetch(sbom, dir),
        ["toolchain", "--out", out] => toolchain::build(out),
        ["verify", "--out", out] => toolchain::verify(out),
        ["buildenv", rest @ ..] => buildenv_cmd(rest),
        ["kernel", "--out", out] => boot::kernel(out),
        ["grub", "--out", out] => boot::grub(out),
        ["initramfs", "--out", out, "--creds", c] => boot::initramfs(out, c),
        ["kernel-smoke"] => boot::smoke(),
        ["sbom-bump", name, ver] => fetch::bump(name, ver),
        _ => Err("usage: nos-build fetch [sbom.json [cache-dir]] | toolchain|verify --out DIR | sbom-bump <name> <version>".into()),
    };
    if r.is_ok() {
        ui::end();
    }
    if let Err(e) = r {
        ui::fail();
        eprintln!("nos-build: {e}");
        std::process::exit(1);
    }
}
