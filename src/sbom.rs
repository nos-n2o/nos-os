//! SBOM (CycloneDX) access: the only list of what gets built.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

pub fn load(path: &str) -> Res<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// Same layout as `jq .`: 2-space indent, trailing newline, key order preserved.
pub fn save(path: &str, v: &Value) -> Res<()> {
    let tmp = format!("{path}.new");
    fs::write(&tmp, serde_json::to_string_pretty(v)? + "\n")?;
    fs::rename(tmp, path)?;
    Ok(())
}

pub fn sha256_file(p: &Path) -> Res<String> {
    let mut f = fs::File::open(p)?;
    let (mut h, mut buf) = (Sha256::new(), [0u8; 1 << 16]);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn components(v: &Value) -> &Vec<Value> {
    v["components"].as_array().expect("components array")
}

pub fn url(c: &Value) -> Option<&str> {
    c["externalReferences"].as_array()?.iter().find(|r| r["type"] == "distribution")?["url"].as_str()
}

pub fn sha(c: &Value) -> Option<&str> {
    c["hashes"].as_array()?.iter().find(|h| h["alg"] == "SHA-256")?["content"].as_str()
}

/// File name of a component's distribution tarball, e.g. "linux-6.12.116.tar.xz".
pub fn tarball_ver(sbom: &str, name: &str, version: &str) -> Res<String> {
    let doc = load(sbom)?;
    let c = components(&doc).iter().find(|c| c["name"] == name && c["version"] == version).ok_or(format!("{name} {version} not in {sbom}"))?;
    Ok(url(c).ok_or("no URL")?.rsplit('/').next().unwrap().to_string())
}

pub fn tarball(sbom_path: &str, name: &str) -> Res<String> {
    let doc = load(sbom_path)?;
    let c = components(&doc).iter().find(|c| c["name"] == name).ok_or(format!("no component {name}"))?;
    Ok(url(c).ok_or("no URL")?.rsplit('/').next().unwrap().to_string())
}
