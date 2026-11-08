//! nos-build: host-side build driver. Orchestrates from outside the containers; nothing of it goes into an image.
mod fetch;
mod sbom;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["fetch"] => fetch::fetch("sbom/toolchain.cdx.json", "cache"),
        ["fetch", sbom] => fetch::fetch(sbom, "cache"),
        ["fetch", sbom, dir] => fetch::fetch(sbom, dir),
        ["sbom-bump", name, ver] => fetch::bump(name, ver),
        _ => Err("usage: nos-build fetch [sbom.json [cache-dir]] | sbom-bump <name> <version>".into()),
    };
    if let Err(e) = r {
        eprintln!("nos-build: {e}");
        std::process::exit(1);
    }
}
