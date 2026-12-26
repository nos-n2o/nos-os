use crate::sbom::{self, Res};
use std::{fs, path::Path, process::Command};

/// Download with the host's curl (no TLS stack in the driver); refuse any file whose SHA-256 differs.
pub(crate) fn download(url: &str, to: &Path) -> Res<()> {
    download_or(url, None, to)
}

/// `download`, then `mirror` if the primary fails (GitHub runners cannot reach busybox.net); the SHA-256 and signature checks still apply.
pub(crate) fn download_or(url: &str, mirror: Option<&str>, to: &Path) -> Res<()> {
    let part = to.with_extension("part");
    let ok = Command::new("curl").args(["-fsSL", "--connect-timeout", "20", "--retry", "3", "--retry-all-errors", "-o"]).arg(&part).arg(url).stdout(crate::ui::out()).stderr(crate::ui::err()).status()?.success();
    if !ok {
        let _ = fs::remove_file(&part);
        if let Some(m) = mirror {
            return download(m, to);
        }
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
            download_or(url, crate::verify::prop(c, "nos-os:mirror"), &f)?;
        }
        if sbom::sha256_file(&f)? != want {
            let _ = fs::remove_file(&f);
            return Err(format!("HASH MISMATCH: {}", f.display()).into());
        }
        crate::ui::log(&format!("ok {}: {}", f.display(), crate::verify::check(c, &f)?));
    }
    Ok(())
}

/// Move one component to a new version: version, purl, bom-ref and URL are rewritten, the SHA-256 is recomputed
/// from the download, after checking its upstream signature (src/verify.rs).
pub fn bump(name: &str, new: &str) -> Res<()> {
    for path in fs::read_dir("sbom")?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(".cdx.json")) {
        let path = path.to_string_lossy().into_owned();
        let mut doc = sbom::load(&path)?;
        let Some(c) = doc["components"].as_array_mut().and_then(|v| v.iter_mut().find(|c| c["name"] == name)) else { continue };
        let old = c["purl"].as_str().ok_or("no purl")?.rsplit('@').next().unwrap().to_string();
        let url = sbom::url(c).ok_or("no URL")?.replace(&old, new);
        let tmp = std::env::temp_dir().join(format!("nos-bump-{}-{}", std::process::id(), url.rsplit('/').next().unwrap()));
        download(&url, &tmp)?;
        let sum = sbom::sha256_file(&tmp)?;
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
        for p in c["properties"].as_array_mut().into_iter().flatten().filter(|p| ["nos-os:sig", "nos-os:sums", "nos-os:mirror", "nos-os:sig-mirror"].contains(&p["name"].as_str().unwrap_or(""))) {
            p["value"] = p["value"].as_str().unwrap().replace(&old, new).into();
        }
        // the new release must verify against the pinned key before the SBOM is touched (a new signer needs its key added to sbom/keys by hand)
        let verdict = crate::verify::check(c, &tmp);
        let _ = fs::remove_file(&tmp);
        for ext in ["sig", "sums"] {
            let _ = fs::remove_file(format!("{}.{ext}", tmp.display()));
        }
        let verdict = verdict?;
        sbom::save(&path, &doc)?;
        println!("{name} {old} -> {new}  sha256 {sum}  {verdict}");
        return Ok(());
    }
    Err(format!("no component {name} in sbom/").into())
}

/// Read Renovate's local-mode report: print and save "<name> <current> <new...>" per available update; with `apply`, bump
/// each (or only `only`) to its first newer version. Replaces the jq + shell loop of `make sbom-update`.
pub fn updates(report: &str, out: &str, apply: bool, only: Option<&str>) -> Res<()> {
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(report)?)?;
    let mut lines = vec![];
    let repo = doc["repositories"].as_object().and_then(|m| m.values().next()).ok_or("no repository in report")?;
    for d in repo["packageFiles"]["jsonata"].as_array().into_iter().flatten().flat_map(|f| f["deps"].as_array().into_iter().flatten()) {
        let new: Vec<&str> = d["updates"].as_array().into_iter().flatten().filter_map(|u| u["newValue"].as_str()).collect();
        if !new.is_empty() {
            lines.push((d["depName"].as_str().unwrap_or("?").to_string(), format!("{} {} {}", d["depName"].as_str().unwrap_or("?"), d["currentValue"].as_str().unwrap_or("?"), new.join(" ")), new[0].to_string()));
        }
    }
    fs::write(Path::new(out).join("sbom-updates.txt"), lines.iter().map(|l| format!("{}\n", l.1)).collect::<String>())?;
    for (name, line, first) in &lines {
        println!("{line}");
        if apply && only.is_none_or(|o| o == name) {
            bump(name, first)?;
        }
    }
    Ok(())
}
