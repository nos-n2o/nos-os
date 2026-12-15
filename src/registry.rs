//! The build image as a GitHub release asset (docs/ci.md): `publish` (run by the owner, by hand) uploads `nos-os-buildenv` and writes
//! `docker/buildenv.lock`; `pull` (CI and developers) downloads exactly that archive, checked by SHA-256, and `docker load`s it.
//! The image holds the toolchain, the buildenv and Rust only: nothing from a creds dir goes into it.
use crate::{fetch, image, release, sbom::{self, Res}, ui};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const REPO: &str = "nos-n2o/nos-os";
const LOCK: &str = "docker/buildenv.lock";
const IMAGE: &str = "nos-os-buildenv:latest"; // always with the tag: `docker save <repo>` takes every tag of the repository
/// What the image is made from: a change to any of these makes the lock stale.
/// ponytail: whole files, so a comment-only edit also asks for a new publish.
const INPUTS: &[&str] = &[
    "sbom/toolchain.cdx.json", "sbom/buildenv.cdx.json", "sbom/rust.cdx.json",
    "docker/builder.Dockerfile", "docker/rustboot.Dockerfile", "docker/buildenv.Dockerfile",
    "src/toolchain.rs", "src/buildenv.rs", "src/rust.rs", "src/recipes.rs", "src/image.rs",
];

fn hash_of(mut r: impl Read) -> Res<String> {
    let (mut h, mut buf) = (Sha256::new(), [0u8; 1 << 16]);
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn inputs_hash(root: &Path) -> Res<String> {
    let mut all = vec![];
    for f in INPUTS {
        let data = fs::read(root.join(f)).map_err(|e| format!("{f}: {e}"))?;
        all.extend(format!("{f}\0{}\0", data.len()).into_bytes());
        all.extend(data);
    }
    hash_of(all.as_slice())
}

/// The release tag (and asset name stem) of one set of inputs.
fn tag(inputs: &str) -> String {
    format!("buildenv-{}", &inputs[..16])
}

fn asset(inputs: &str) -> PathBuf {
    Path::new("cache").join(format!("nos-os-{}.tar.zst", tag(inputs)))
}

/// The asset hash of a lock that matches the inputs.
fn check_lock<'a>(lock: &'a Value, inputs: &str) -> Res<&'a str> {
    if lock["inputs_sha256"] != inputs {
        return Err(format!("{LOCK} is stale: the build image's inputs changed since it was published (the owner runs `nos-build publish`, or build it: docs/buildenv.md)").into());
    }
    lock["sha256"].as_str().ok_or_else(|| format!("{LOCK}: no sha256").into())
}

fn docker(args: &[&str]) -> Res<()> {
    if Command::new("docker").args(args).stdout(ui::out()).stderr(ui::err()).status()?.success() {
        Ok(())
    } else {
        Err(format!("docker {} failed", args.join(" ")).into())
    }
}

/// `check`: only verify that the lock matches this tree.
pub fn pull(check: bool) -> Res<()> {
    let lock = sbom::load(LOCK).map_err(|e| format!("{LOCK}: {e} (written by `nos-build publish`)"))?;
    let inputs = inputs_hash(Path::new("."))?;
    let want = check_lock(&lock, &inputs)?;
    if check {
        println!("{LOCK}: matches the build image's inputs");
        return Ok(());
    }
    let file = asset(&inputs);
    fs::create_dir_all("cache")?;
    if !file.exists() {
        ui::begin("pull: download");
        let name = file.file_name().unwrap().to_string_lossy();
        fetch::download(&format!("https://github.com/{REPO}/releases/download/{}/{name}", tag(&inputs)), &file)?;
    }
    ui::begin("pull: check and load");
    if sbom::sha256_file(&file)? != want {
        let _ = fs::remove_file(&file);
        return Err(format!("HASH MISMATCH: {} (removed)", file.display()).into());
    }
    docker(&["load", "-i", &file.to_string_lossy()]) // the archive carries the name IMAGE
}

/// SHA-256 of the tar inside `<dir>/<name>.tar.zst`, which must be the one its `.sha256` records.
fn tar_hash(dir: &str, name: &str) -> Res<String> {
    let path = format!("{dir}/{name}.tar.zst");
    let mut z = Command::new("zstd").args(["-dcq", &path]).stdout(Stdio::piped()).spawn()?;
    let got = hash_of(z.stdout.take().unwrap())?;
    let recorded = fs::read_to_string(format!("{dir}/{name}.tar.sha256")).map_err(|e| format!("{dir}/{name}.tar.sha256: {e}"))?;
    if !z.wait()?.success() || recorded.split_whitespace().next() != Some(&got) {
        return Err(format!("{path} is not the tar of {name}.tar.sha256").into());
    }
    Ok(got)
}

fn output(c: &mut Command) -> Res<String> {
    let o = c.output()?;
    if !o.status.success() {
        return Err(format!("{c:?}: {}", String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// `dry_run`: everything but the upload (to test `pull`; its lock must not be committed).
pub fn publish(out: &str, dry_run: bool) -> Res<()> {
    let head = output(Command::new("git").args(["rev-parse", "HEAD"]))?;
    let dirty = output(Command::new("git").args(["status", "--porcelain", "--", ".", &format!(":!{LOCK}")]))?;
    if !dry_run && !dirty.is_empty() {
        return Err(format!("the tree is not clean:\n{dirty}").into());
    }
    let inputs = inputs_hash(Path::new("."))?;
    ui::begin("publish: check the tars");
    let bout = format!("{out}/passB");
    let (toolchain, buildenv, rust) = (tar_hash(out, "toolchain")?, tar_hash(&bout, "buildenv")?, tar_hash(out, "rust")?);
    image::image(out, &bout)?; // the published image is made from exactly these tars, not from whatever is tagged locally
    let rustc = output(Command::new("docker").args(["run", "--rm", "--network", "none", IMAGE, "/opt/rust/bin/rustc", "--version"]))?;
    let want = release::sbom_rustc()?;
    if rustc.split_whitespace().nth(1) != Some(want.as_str()) {
        return Err(format!("{IMAGE} has {rustc:?}, sbom/rust.cdx.json ends at {want}").into());
    }
    ui::begin("publish: docker save | zstd");
    let file = asset(&inputs);
    fs::create_dir_all("cache")?;
    // --platform: the image only, without buildx's provenance attestation (builder metadata)
    let mut save = Command::new("docker").args(["save", "--platform", "linux/amd64", IMAGE]).stdout(Stdio::piped()).stderr(ui::err()).spawn()?;
    let z = Command::new("zstd").args(["-19", "-T0", "-q", "-f", "-o"]).arg(&file).stdin(save.stdout.take().unwrap()).status()?;
    if !save.wait()?.success() || !z.success() {
        return Err("docker save | zstd failed".into());
    }
    let sum = sbom::sha256_file(&file)?;
    if !dry_run {
        ui::begin("publish: upload");
        let notes = format!(
            "The nos-os build image (musl toolchain, kernel build environment, Rust {want}), loaded by `nos-build pull`. Not a product image.\n\n\
             Exact upstream sources and hashes of everything in it: sbom/toolchain.cdx.json, sbom/buildenv.cdx.json and sbom/rust.cdx.json at commit {head}.\n\n\
             tar SHA-256: toolchain {toolchain}, buildenv {buildenv}, rust {rust}."
        );
        let st = Command::new("gh").args(["release", "create", &tag(&inputs)]).arg(&file)
            .args(["--repo", REPO, "--target", &head, "--latest=false", "--title", &tag(&inputs), "--notes", &notes])
            .stdout(ui::out()).stderr(ui::err()).status()?;
        if !st.success() {
            return Err("gh release create failed (is HEAD pushed? does the release exist already?)".into());
        }
    }
    sbom::save(LOCK, &json!({
        "tag": tag(&inputs),
        "inputs_sha256": inputs,
        "sha256": sum,
        "toolchain_tar_sha256": toolchain,
        "buildenv_tar_sha256": buildenv,
        "rust_tar_sha256": rust,
    }))?;
    let size = fs::metadata(&file)?.len() >> 20;
    ui::end();
    if dry_run {
        println!("dry run: {} ({size} MiB) and {LOCK} written, nothing uploaded; do not commit this lock", file.display());
    } else {
        println!("published {} ({size} MiB); commit {LOCK}", tag(&inputs));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_goes_stale_with_any_input() {
        let d = std::env::temp_dir().join(format!("nos-registry-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for f in INPUTS {
            fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            fs::write(d.join(f), "a").unwrap();
        }
        let h = inputs_hash(&d).unwrap();
        let lock = json!({ "inputs_sha256": h, "sha256": "x" });
        assert_eq!(check_lock(&lock, &h).unwrap(), "x");
        assert_eq!(tag(&h).len(), "buildenv-".len() + 16);
        for f in INPUTS {
            fs::write(d.join(f), "b").unwrap();
            assert!(check_lock(&lock, &inputs_hash(&d).unwrap()).is_err(), "{f}");
            fs::write(d.join(f), "a").unwrap();
        }
        fs::remove_file(d.join(INPUTS[0])).unwrap();
        assert!(inputs_hash(&d).is_err());
        let _ = fs::remove_dir_all(&d);
        // the real tree has every listed file
        inputs_hash(Path::new(".")).unwrap();
    }
}
