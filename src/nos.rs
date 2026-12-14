//! Build the NOS workspace (../nos) with the image's Rust, offline (docs/rust.md), the way its manifest says (`build.musl`): shared
//! objects from unpatched sources. The dependencies are vendored on the host (`cargo vendor`, the only network step) into
//! <out>/nos/vendor; the build runs in nos-os-buildenv with --network none and the sources mounted read-only.
//! Result, in the work dir <out>/nos: target/<profile>/, plus the source's manifest.json and nos-sshd.pam, checked at packaging.
//! `--dev` adds the manifest's dev cargo features and dev binaries, into the work dir <out>/nos/target-dyn-dev (<profile>/ under it):
//! prod builds never read that directory.
//! SOURCE_DATE_EPOCH is the source commit's time: nos bakes its build time (daemon/build.rs), so two builds of one commit are identical.
use crate::{docker::Session, manifest, sbom::Res, ui};
use std::{fs, os::unix::fs::MetadataExt, path::Path, process::Command};

/// A branch, tag, commit or `refs/pull/N/head` that git cannot take for an option or a refspec.
fn check_ref(r: &str) -> Res<&str> {
    if r.starts_with('-') || r.starts_with('+') || r.contains("..") || r.chars().any(|c| c.is_whitespace() || c.is_control() || ":*?[\\^~".contains(c)) {
        return Err(format!("{r:?} is not a git ref name").into());
    }
    Ok(r)
}

/// `nos-build nos-src`: check NOS out of `url` into the new dir `dest`: `rev` if given, else the branch named `branch` if the NOS
/// repository has one, else its default branch. Returns the commit.
pub fn source(url: &str, dest: &str, rev: Option<&str>, branch: Option<&str>) -> Res<String> {
    let dest = Path::new(dest);
    if dest.exists() {
        return Err(format!("{} exists (nos-src only checks out into a new directory)", dest.display()).into());
    }
    let want = match (rev, branch) {
        (Some(r), _) => check_ref(r)?.to_string(),
        (None, Some(b)) => {
            let head = format!("refs/heads/{}", check_ref(b)?);
            let st = Command::new("git").args(["ls-remote", "--exit-code", url, &head]).stdout(std::process::Stdio::null()).status()?;
            match st.code() {
                Some(0) => head,
                Some(2) => "HEAD".into(), // no such branch
                _ => return Err(format!("git ls-remote {url} failed").into()),
            }
        }
        (None, None) => "HEAD".into(),
    };
    fs::create_dir_all(dest)?;
    git(dest, &["init", "-q"])?;
    git(dest, &["fetch", "-q", "--depth", "1", url, &want])?;
    git(dest, &["checkout", "-q", "--detach", "FETCH_HEAD"])?;
    git(dest, &["rev-parse", "HEAD"])
}

/// The work dir `nos-build nos [--dev]` leaves its result in.
pub fn work(out: &str, dev: bool) -> String {
    if dev { format!("{out}/nos/target-dyn-dev") } else { format!("{out}/nos") }
}

/// Where the binaries of a work dir are (cargo's layout).
pub fn bin_dir(work: &str, dev: bool, profile: &str) -> String {
    if dev { format!("{work}/{profile}") } else { format!("{work}/target/{profile}") }
}

fn git(src: &std::path::Path, args: &[&str]) -> Res<String> {
    let o = Command::new("git").arg("-C").arg(src).args(args).output()?;
    if !o.status.success() {
        return Err(format!("git {} failed in the NOS source: {}", args[0], String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

pub fn build(out: &str, src: &str, dev: bool) -> Res<()> {
    let src = fs::canonicalize(src).map_err(|e| format!("NOS source {src}: {e}"))?;
    let work = format!("{out}/nos");
    let meta = self::work(out, dev);
    fs::create_dir_all(&work)?;
    fs::create_dir_all(&meta)?;
    let work = fs::canonicalize(&work)?;
    // written again only after a successful build, so they always describe the binaries beside them
    for f in ["manifest.json", "nos-sshd.pam"] {
        let _ = fs::remove_file(Path::new(&meta).join(f));
    }
    let text = fs::read_to_string(src.join("packaging/manifest.json")).map_err(|e| format!("{}: packaging/manifest.json: {e}", src.display()))?;
    let pam = fs::read(src.join("pam/nos-sshd.pam")).map_err(|e| format!("{}: pam/nos-sshd.pam: {e}", src.display()))?;
    let m = manifest::parse(&text)?;
    let rev = git(&src, &["rev-parse", "--short", "HEAD"])?;
    let time = git(&src, &["log", "-1", "--format=%ct", "HEAD"])?;

    ui::begin("nos: cargo vendor on the host");
    let _ = fs::remove_dir_all(work.join("vendor"));
    let o = Command::new("cargo").args(["vendor", "--locked"]).arg(work.join("vendor")).current_dir(&src).stderr(ui::err()).output()?;
    if !o.status.success() { return Err("cargo vendor failed in the NOS source".into()); }
    fs::write(work.join("config.toml"), "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[source.vendored-sources]\ndirectory = \"/work/vendor\"\n[net]\noffline = true\n")?;

    let md = fs::metadata(".")?;
    let (s_, w_) = (src.to_string_lossy().into_owned(), work.to_string_lossy().into_owned());
    crate::fetch::fetch("sbom/rootfs.cdx.json", "cache")?;
    let mut s = Session::start_as("nos-os-buildenv", &[(&s_, "/nos", true), (&w_, "/work", false), ("cache", "/cache", true)], Some(&format!("{}:{}", md.uid(), md.gid())))?;
    s.env("HOME", "/tmp");
    // nos-pam (pam_nos.so) links -lpam: the same Linux-PAM the rootfs ships, built here into the work dir
    ui::begin("nos: linux-pam");
    crate::boot::linux_pam(&mut s, "/work/pam-src", "/work/pam")?;
    s.env("LIBRARY_PATH", "/work/pam/lib");
    s.env("RUSTFLAGS", &m.build.rustflags);
    for (k, v) in &m.build.env {
        s.env(k, v);
    }
    s.env("NOS_BUILD_REV", &rev);
    s.env("SOURCE_DATE_EPOCH", &time);
    s.env("CARGO_TARGET_DIR", if dev { "/work/target-dyn-dev" } else { "/work/target" });
    s.cwd = "/nos".into();
    let mut features = s.out(&["cat", &format!("/nos/{}", m.build.features_file)])?.trim().to_string();
    if dev {
        features = format!("{features},{}", s.out(&["cat", &format!("/nos/{}", m.dev_features_file)])?.trim());
    }
    let cargo = ["cargo", "build", "--offline", "--locked", "--config", "/work/config.toml", "--profile", m.build.profile.as_str()];
    ui::begin("nos: cargo build (offline): daemons");
    let mut a: Vec<&str> = cargo.to_vec();
    a.push("--workspace");
    for x in &m.build.exclude {
        a.extend(["--exclude", x]);
    }
    a.extend(["--features", features.as_str()]);
    for b in m.binaries.iter().chain(m.dev_binaries.iter().filter(|_| dev)) {
        a.extend(["--bin", &b.name]);
    }
    s.run(&a)?;
    ui::begin("nos: cargo build (offline): modules");
    let mut a: Vec<&str> = cargo.to_vec();
    for x in &m.modules {
        a.extend(["-p", &x.package]);
    }
    s.run(&a)?;
    fs::write(Path::new(&meta).join("manifest.json"), text)?;
    fs::write(Path::new(&meta).join("nos-sshd.pam"), pam)?;
    ui::end();
    println!("nos: built {rev}, binaries in {}", bin_dir(&meta, dev, &m.build.profile));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_selection() {
        let d = std::env::temp_dir().join(format!("nos-src-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let origin = d.join("origin");
        fs::create_dir_all(&origin).unwrap();
        let g = |args: &[&str]| git(&origin, &[&["-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false"], args].concat()).unwrap();
        g(&["init", "-q", "-b", "master"]);
        g(&["commit", "-qm", "a", "--allow-empty"]);
        let master = g(&["rev-parse", "HEAD"]);
        g(&["checkout", "-q", "-b", "feature/x"]);
        g(&["commit", "-qm", "b", "--allow-empty"]);
        let feature = g(&["rev-parse", "HEAD"]);
        g(&["checkout", "-q", "master"]);
        let url = origin.to_string_lossy().into_owned();
        let get = |n: &str, rev: Option<&str>, branch: Option<&str>| source(&url, &d.join(n).to_string_lossy(), rev, branch);
        assert_eq!(get("1", None, Some("feature/x")).unwrap(), feature, "same-named branch");
        assert_eq!(get("2", None, Some("no-such")).unwrap(), master, "default branch");
        assert_eq!(get("3", None, None).unwrap(), master);
        assert_eq!(get("4", Some(&master), Some("feature/x")).unwrap(), master, "an explicit ref wins");
        assert_eq!(get("5", Some("feature/x"), None).unwrap(), feature);
        assert!(get("1", None, None).is_err(), "never into an existing dir");
        assert!(get("6", Some("no-such"), None).is_err(), "an explicit ref never falls back");
        for bad in ["--upload-pack=x", "a:b", "a b", "+a", "a..b", "a*"] {
            assert!(get("7", Some(bad), None).is_err() && get("7", None, Some(bad)).is_err(), "{bad}");
        }
        let _ = fs::remove_dir_all(&d);
    }
}
