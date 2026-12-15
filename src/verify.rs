//! Upstream signature check (issue #1): a component's tarball must carry a valid signature by the key pinned in the SBOM
//! (`nos-os:sig` detached, `nos-os:sums` a signed SHA-256 list, or both: a detached signature of the list, plus `nos-os:sig-key`, the primary fingerprint), or say why it cannot
//! (`nos-os:unsigned`). The key is read from `sbom/keys/<fingerprint>.asc` into a throwaway GNUPGHOME: nothing is fetched at build time.
//! An expired key is accepted (upstreams rotate; the signature predates the expiry or gpg would say BADSIG); a revoked one is not.
//! ponytail: the pinned fingerprints were themselves taken from the keyservers/keyrings (TOFU, once, reviewable in git); no web-of-trust.
use crate::sbom::{self, Res};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

pub(crate) fn prop<'a>(c: &'a Value, k: &str) -> Option<&'a str> {
    c["properties"].as_array()?.iter().find(|p| p["name"] == k)?["value"].as_str()
}

/// Checks `file` (the downloaded tarball of `c`); returns a one-line verdict, an error if the signature is missing, wrong or by another key.
pub fn check(c: &Value, file: &Path) -> Res<String> {
    if let Some(why) = prop(c, "nos-os:unsigned") {
        return Ok(format!("unsigned ({why})"));
    }
    let key = prop(c, "nos-os:sig-key").ok_or("no signature record (nos-os:sig-key or nos-os:unsigned)")?.to_uppercase();
    // `sig` alone: detached signature of the tarball. `sums` alone: clearsigned SHA-256 list. Both (CMake): detached signature of the list.
    let (url, list_url) = match (prop(c, "nos-os:sig"), prop(c, "nos-os:sums")) {
        (Some(s), l) => (s, l),
        (_, Some(u)) => (u, None),
        _ => return Err("nos-os:sig-key without nos-os:sig or nos-os:sums".into()),
    };
    let sums = prop(c, "nos-os:sums").is_some();
    let sig = format!("{}.sig", file.display());
    let list = format!("{}.sums", file.display());
    for (u, to) in [(Some(url), &sig), (list_url, &list)] {
        if let Some(u) = u.filter(|_| !Path::new(to).exists()) {
            let mirror = if to == &sig { prop(c, "nos-os:sig-mirror") } else { None };
            crate::fetch::download_or(u, mirror, Path::new(to))?;
        }
    }
    let home = std::env::temp_dir().join(format!("nos-gpg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home)?;
    fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let r = (|| -> Res<String> {
        let gpg = |args: &[&str]| Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--status-fd", "1"]).args(args).output();
        let imp = gpg(&["--import", &format!("sbom/keys/{key}.asc")])?;
        if !imp.status.success() {
            return Err(format!("cannot import sbom/keys/{key}.asc: {}", String::from_utf8_lossy(&imp.stderr)).into());
        }
        let plain = home.join("plain");
        let o = match (sums, list_url) {
            (true, None) => gpg(&["--output", &plain.to_string_lossy(), "--decrypt", &sig])?,
            (true, Some(_)) => gpg(&["--verify", &sig, &list])?,
            _ => gpg(&["--verify", &sig, &file.to_string_lossy()])?,
        };
        let st = String::from_utf8_lossy(&o.stdout);
        // VALIDSIG <signing fpr> <date> <ts> <expire> <ver> <res> <pk> <hash> <class> <primary fpr>
        let primary = st.lines().find(|l| l.starts_with("[GNUPG:] VALIDSIG ")).and_then(|l| l.split(' ').last());
        if !o.status.success() || st.contains("] REVKEYSIG ") || primary.map(str::to_uppercase) != Some(key.clone()) {
            return Err(format!("BAD SIGNATURE for {} (want key {key}): {}", file.display(), String::from_utf8_lossy(&o.stderr).trim()).into());
        }
        if sums {
            let name = file.file_name().unwrap().to_string_lossy();
            let want = format!("{}  {name}", sbom::sha(c).ok_or("no SHA-256")?);
            let signed = if list_url.is_some() { Path::new(&list) } else { &plain };
            if !fs::read_to_string(signed)?.lines().any(|l| l == want) {
                return Err(format!("{name}: the signed sums list does not contain the SBOM hash").into());
            }
        }
        Ok(format!("signed by {}", &key[24..]))
    })();
    let _ = fs::remove_dir_all(&home);
    r
}
