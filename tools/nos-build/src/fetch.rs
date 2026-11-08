use crate::sbom::{self, Res};
use std::{fs, path::Path, process::Command};

/// Download with the host's curl (no TLS stack in the driver); refuse any file whose SHA-256 differs.
fn download(url: &str, to: &Path) -> Res<()> {
    let part = to.with_extension("part");
    let ok = Command::new("curl").args(["-fsSL", "--retry", "3", "-o"]).arg(&part).arg(url).status()?.success();
    if !ok {
        let _ = fs::remove_file(&part);
        return Err(format!("download failed: {url}").into());
    }
    fs::rename(part, to)?;
    Ok(())
}

pub fn fetch(sbom_path: &str, dir: &str) -> Res<()> {
    fs::create_dir_all(dir)?;
    for c in sbom::components(&sbom::load(sbom_path)?) {
        let (url, want) = (sbom::url(c).ok_or("component without URL")?, sbom::sha(c).ok_or("component without SHA-256")?);
        let f = Path::new(dir).join(url.rsplit('/').next().unwrap());
        if !f.exists() {
            download(url, &f)?;
        }
        if sbom::sha256_file(&f)? != want {
            let _ = fs::remove_file(&f);
            return Err(format!("HASH MISMATCH: {}", f.display()).into());
        }
        println!("ok {}", f.display());
    }
    Ok(())
}

/// Move one component to a new version: version, purl, bom-ref and URL are rewritten, the SHA-256 is recomputed
/// from the download. ponytail: the hash is trust-on-first-use (issue #1); verify upstream signatures here once that lands.
pub fn bump(name: &str, new: &str) -> Res<()> {
    for path in fs::read_dir("sbom")?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(".cdx.json")) {
        let path = path.to_string_lossy().into_owned();
        let mut doc = sbom::load(&path)?;
        let Some(c) = doc["components"].as_array_mut().and_then(|v| v.iter_mut().find(|c| c["name"] == name)) else { continue };
        let old = c["purl"].as_str().ok_or("no purl")?.rsplit('@').next().unwrap().to_string();
        let url = sbom::url(c).ok_or("no URL")?.replace(&old, new);
        let tmp = std::env::temp_dir().join(format!("nos-bump-{}", std::process::id()));
        download(&url, &tmp)?;
        let sum = sbom::sha256_file(&tmp)?;
        let _ = fs::remove_file(&tmp);
        c["version"] = new.into();
        for k in ["purl", "bom-ref"] {
            c[k] = c[k].as_str().ok_or("missing field")?.replace(&old, new).into();
        }
        for r in c["externalReferences"].as_array_mut().unwrap().iter_mut().filter(|r| r["type"] == "distribution") {
            r["url"] = url.clone().into();
        }
        for h in c["hashes"].as_array_mut().unwrap().iter_mut().filter(|h| h["alg"] == "SHA-256") {
            h["content"] = sum.clone().into();
        }
        sbom::save(&path, &doc)?;
        println!("{name} {old} -> {new}  sha256 {sum}");
        return Ok(());
    }
    Err(format!("no component {name} in sbom/").into())
}
