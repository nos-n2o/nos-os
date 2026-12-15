//! NOS's `packaging/manifest.json`: what an image must provide to run NOS. `image/nos-manifest.json` is its reviewed byte copy;
//! everything the NOS image carries (binaries, modes, capabilities, ids, directories, init's service table) is generated from it.
//! Parsing refuses what it does not understand: a new key or capability must be looked at before an image ships it (docs/rootfs.md).
use crate::sbom::Res;
use serde_json::{Map, Value};
use std::{fs, path::Path};

/// The committed, reviewed copy, and the PAM stack we ship (paths from the repo root).
pub const REVIEWED: &str = "image/nos-manifest.json";
pub const PAM: &str = "image/etc/pam.d/nos-sshd";

#[derive(Debug, Clone)]
pub struct Binary {
    pub name: String,
    pub caps: u32,
    pub mode: u32,
    pub gid: u32,
}

#[derive(Debug)]
pub struct Module {
    pub name: String,
    pub package: String,
    pub artifact: String,
}

#[derive(Debug)]
pub struct Dir {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug)]
pub struct Build {
    pub profile: String,
    pub rustflags: String,
    pub env: Vec<(String, String)>,
    pub features_file: String,
    pub exclude: Vec<String>,
}

/// The musl view of the manifest (glibc-only binaries and modules are dropped).
#[derive(Debug)]
pub struct Manifest {
    pub binaries: Vec<Binary>,
    pub modules: Vec<Module>,
    pub group: String,
    pub gid: u32,
    /// (name, uid), sorted by uid.
    pub users: Vec<(String, u32)>,
    pub own_group: Vec<String>,
    pub dirs: Vec<Dir>,
    pub entry_uid: u32,
    /// argv[0] is the absolute path.
    pub entry_argv: Vec<String>,
    pub sysctls: Vec<(String, String)>,
    pub min_sysctls: Vec<(String, i64)>,
    /// (path, symlink target)
    pub links: Vec<(String, String)>,
    pub kernel_symbols: Vec<String>,
    pub kernel_min: String,
    pub build: Build,
    /// The dev image only: what the `dev` section adds (release builds refuse these names).
    pub dev_binaries: Vec<Binary>,
    /// `host.container_capabilities`: what a container runtime must allow (docs/container.md).
    pub container_caps: Vec<String>,
    pub dev_features_file: String,
}

const CAPS: &[(&str, u32)] = &[("chown", 0), ("kill", 5), ("setgid", 6), ("setuid", 7), ("net_bind_service", 10), ("net_admin", 12), ("net_raw", 13), ("sys_time", 25)];

fn obj<'a>(v: &'a Value, what: &str) -> Res<&'a Map<String, Value>> {
    v.as_object().ok_or_else(|| format!("manifest: {what} is not an object").into())
}

fn known(m: &Map<String, Value>, keys: &[&str], what: &str) -> Res<()> {
    match m.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(format!("manifest: unknown key {k:?} in {what}").into()),
        None => Ok(()),
    }
}

/// Every string that ends up in passwd, a C header, a command line or a path: no spaces, quotes, colons, newlines or `..`.
fn safe(v: &Value, what: &str) -> Res<String> {
    let s = v.as_str().ok_or_else(|| format!("manifest: {what} is not a string"))?;
    if s.is_empty() || s.contains("..") || !s.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c)) {
        return Err(format!("manifest: {what}: refused string {s:?}").into());
    }
    Ok(s.into())
}

fn name(s: &str, what: &str) -> Res<String> {
    if s.starts_with(['.', '-']) || s.contains('/') {
        return Err(format!("manifest: {what}: refused name {s:?}").into());
    }
    safe(&Value::from(s), what)
}

fn list(v: &Value, what: &str) -> Res<Vec<String>> {
    v.as_array().ok_or_else(|| format!("manifest: {what} is not a list"))?.iter().map(|x| safe(x, what)).collect()
}

fn num(v: &Value, what: &str) -> Res<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| format!("manifest: {what} is not a number").into())
}

fn mode(v: &Value, what: &str) -> Res<u32> {
    v.as_str().and_then(|s| u32::from_str_radix(s, 8).ok()).filter(|m| *m <= 0o7777).ok_or_else(|| format!("manifest: {what}: bad mode").into())
}

/// Entries of `libc` other than musl are not ours.
fn musl(e: &Map<String, Value>) -> bool {
    e.get("libc").is_none_or(|v| v == "musl")
}

pub fn parse(text: &str) -> Res<Manifest> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("manifest: {e}"))?;
    let top = obj(&root, "manifest")?;
    known(top, &["version", "binaries", "modules", "group", "users", "own_group", "directories", "entrypoint", "login", "external_programs", "files", "kernel", "sysctls", "host", "build", "dev"], "manifest")?;
    if root["version"] != 1 {
        return Err("manifest: version is not 1".into());
    }

    let gkeys = obj(&root["group"], "group")?;
    known(gkeys, &["name", "gid"], "group")?;
    let (group, gid) = (name(root["group"]["name"].as_str().unwrap_or(""), "group.name")?, num(&root["group"]["gid"], "group.gid")?);
    let mut users = vec![];
    for (u, id) in obj(&root["users"], "users")? {
        users.push((name(u, "users")?, num(id, "users")?));
    }
    users.sort_by_key(|u| u.1);
    // root, tty (5, container only) and sshd (74) are the image's own entries; `nos` (uid 991) shares its number with group `nos` by design
    let mut seen = std::collections::BTreeSet::from([0, 5, 74]);
    if seen.contains(&gid) || users.iter().any(|u| !seen.insert(u.1) || ["root", "sshd"].contains(&u.0.as_str())) {
        return Err("manifest: users/group: an id or name is used twice (or is root's or sshd's)".into());
    }
    let own_group = list(&root["own_group"], "own_group")?;
    if own_group.iter().any(|g| *g == group || !users.iter().any(|u| u.0 == *g && u.1 != gid)) {
        return Err("manifest: own_group: not a user with a number of its own".into());
    }
    let uid_of = |n: &str| -> Res<u32> {
        if n == "root" {
            return Ok(0);
        }
        users.iter().find(|u| u.0 == n).map(|u| u.1).ok_or_else(|| format!("manifest: unknown user {n:?}").into())
    };
    let gid_of = |n: &str| -> Res<u32> {
        match n {
            "root" => Ok(0),
            n if n == group => Ok(gid),
            n if own_group.iter().any(|g| g == n) => uid_of(n),
            n => Err(format!("manifest: unknown group {n:?}").into()),
        }
    };

    let parse_binaries = |v: &Value, what: &str| -> Res<Vec<Binary>> {
        let mut binaries = vec![];
        for (n, b) in obj(v, what)? {
            let (n, e) = (name(n, what)?, obj(b, "a binary")?);
            known(e, &["caps", "mode", "group", "libc"], &n)?;
            if !musl(e) {
                continue;
            }
            let mut caps = 0;
            if let Some(l) = e.get("caps") {
                for c in list(l, "caps")? {
                    let bit = CAPS.iter().find(|x| x.0 == c).ok_or_else(|| format!("manifest: {n}: unknown capability {c:?}"))?.1;
                    caps |= 1 << bit;
                }
            }
            let m = e.get("mode").map_or(Ok(0o755), |v| mode(v, &n))?;
            let g = e.get("group").map_or(Ok(0), |v| gid_of(&safe(v, &n)?))?;
            // a capability binary is for group nos only
            if caps != 0 && m & 0o007 != 0 {
                return Err(format!("manifest: {n}: file capabilities on a world-accessible binary").into());
            }
            binaries.push(Binary { name: n, caps, mode: m, gid: g });
        }
        Ok(binaries)
    };
    let binaries = parse_binaries(&root["binaries"], "binaries")?;
    let dev = obj(&root["dev"], "dev")?;
    known(dev, &["cargo_features", "binaries", "tools"], "dev")?;
    let dev_binaries = parse_binaries(&root["dev"]["binaries"], "dev.binaries")?;
    if dev_binaries.iter().any(|d| binaries.iter().any(|b| b.name == d.name)) {
        return Err("manifest: a dev binary has the name of a prod one".into());
    }
    let dev_features_file = safe(&root["dev"]["cargo_features"], "dev.cargo_features")?;
    if dev_features_file.starts_with('/') {
        return Err("manifest: dev.cargo_features is not relative".into());
    }

    let mut modules = vec![];
    for (n, m) in obj(&root["modules"], "modules")? {
        let (n, e) = (name(n, "modules")?, obj(m, "a module")?);
        known(e, &["package", "artifact", "install", "libc"], &n)?;
        if !musl(e) {
            continue;
        }
        if m["install"] != "pam security directory" {
            return Err(format!("manifest: {n}: unknown install target").into());
        }
        modules.push(Module { name: n, package: safe(&m["package"], "package")?, artifact: safe(&m["artifact"], "artifact")? });
    }

    let mut dirs = vec![];
    for (p, d) in obj(&root["directories"], "directories")? {
        let e = obj(d, p)?;
        known(e, &["owner", "group", "mode", "persistent"], p)?;
        let path = safe(&Value::from(p.as_str()), "directories")?;
        if !path.starts_with('/') {
            return Err(format!("manifest: {path}: not absolute").into());
        }
        dirs.push(Dir { uid: uid_of(&safe(&d["owner"], p)?)?, gid: gid_of(&safe(&d["group"], p)?)?, mode: mode(&d["mode"], p)?, path });
    }

    let ep = obj(&root["entrypoint"], "entrypoint")?;
    known(ep, &["user", "command"], "entrypoint")?;
    let entry_uid = uid_of(&safe(&root["entrypoint"]["user"], "entrypoint.user")?)?;
    let mut entry_argv = list(&root["entrypoint"]["command"], "entrypoint.command")?;
    let first = entry_argv.first_mut().ok_or("manifest: empty entrypoint")?;
    if !binaries.iter().any(|b| b.name == *first) {
        return Err(format!("manifest: entrypoint {first:?} is not a listed binary").into());
    }
    *first = format!("/usr/local/bin/{first}");

    let mut sysctls = vec![];
    for (k, v) in obj(&root["sysctls"], "sysctls")? {
        let v = v.as_i64().ok_or_else(|| format!("manifest: sysctl {k} is not a number"))?;
        sysctls.push((safe(&Value::from(k.as_str()), "sysctls")?, v.to_string()));
    }
    let mut min_sysctls = vec![];
    for (k, v) in obj(&root["host"]["minimum_sysctls"], "host.minimum_sysctls")? {
        min_sysctls.push((safe(&Value::from(k.as_str()), "minimum_sysctls")?, v.as_i64().ok_or_else(|| format!("manifest: {k} is not a number"))?));
    }

    let mut links = vec![];
    for (p, f) in obj(&root["files"], "files")? {
        known(obj(f, p)?, &["symlink"], p)?;
        links.push((safe(&Value::from(p.as_str()), "files")?, safe(&f["symlink"], p)?));
    }

    let k = obj(&root["kernel"], "kernel")?;
    known(k, &["min_version", "modules", "test_modules", "features"], "kernel")?;
    let mut kernel_symbols = list(&root["kernel"]["features"], "kernel.features")?;
    for (n, v) in obj(&root["kernel"]["modules"], "kernel.modules")? {
        kernel_symbols.push(safe(v, n)?);
    }

    let b = &root["build"]["musl"];
    known(obj(&root["build"], "build")?, &["musl"], "build")?;
    known(obj(b, "build.musl")?, &["profile", "rustflags", "env", "features_file", "exclude"], "build.musl")?;
    let mut env = vec![];
    if let Some(e) = b.get("env") {
        for (k, v) in obj(e, "build.musl.env")? {
            env.push((safe(&Value::from(k.as_str()), "env")?, safe(v, k)?));
        }
    }
    let features_file = safe(&b["features_file"], "features_file")?;
    if features_file.starts_with('/') {
        return Err("manifest: features_file is not relative".into());
    }
    let build = Build {
        profile: name(b["profile"].as_str().unwrap_or(""), "build.musl.profile")?,
        rustflags: b["rustflags"].as_str().ok_or("manifest: no rustflags")?.into(), // one argv/env value, never through a shell
        env,
        features_file,
        exclude: list(&b["exclude"], "exclude")?,
    };

    Ok(Manifest {
        binaries, modules, group, gid, users, own_group, dirs, entry_uid, entry_argv, sysctls, min_sysctls, links, kernel_symbols,
        kernel_min: safe(&root["kernel"]["min_version"], "min_version")?,
        build,
        dev_binaries,
        dev_features_file,
        container_caps: list(&root["host"]["container_capabilities"], "host.container_capabilities")?,
    })
}

impl Manifest {
    pub fn uid(&self, user: &str) -> Res<u32> {
        self.users.iter().find(|u| u.0 == user).map(|u| u.1).ok_or_else(|| format!("manifest: no user {user:?}").into())
    }

    pub fn dir(&self, path: &str) -> Res<&Dir> {
        self.dirs.iter().find(|d| d.path == path).ok_or_else(|| format!("manifest: no directory {path}").into())
    }

    /// Lines appended to the image's passwd: no password (no shadow entry), no shell, no home.
    pub fn passwd(&self) -> String {
        self.users.iter().map(|(n, u)| format!("{n}:x:{u}:{}:NOS:/nonexistent:/bin/false\n", if self.own_group.contains(n) { *u } else { self.gid })).collect()
    }

    pub fn group_lines(&self) -> String {
        let own = self.users.iter().filter(|u| self.own_group.contains(&u.0)).map(|(n, u)| format!("{n}:x:{u}:\n"));
        std::iter::once(format!("{}:x:{}:\n", self.group, self.gid)).chain(own).collect()
    }

    /// `nos_manifest.h`, included by init/init.c under -DNOS.
    pub fn init_header(&self) -> Res<String> {
        let mut h = String::from("/* generated by nos-build from image/nos-manifest.json */\n");
        h += &format!("#define NOS_GID {}\n#define NOS_WD_UID {}\n#define NOS_CLI_UID {}\n", self.gid, self.entry_uid, self.uid("nos")?);
        h += &format!("#define NOS_ENTRYPOINT {}\n", self.entry_argv.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(", "));
        h += "#define NOS_DIRS";
        for d in &self.dirs {
            h += &format!(" \\\n\t{{ \"{}\", {}, {}, 0{:o} }},", d.path, d.uid, d.gid, d.mode);
        }
        h += "\n#define NOS_SYSCTLS";
        for (k, v) in &self.sysctls {
            h += &format!(" \\\n\t{{ \"{k}\", \"{v}\" }},");
        }
        h += "\n";
        Ok(h)
    }

    /// `host.minimum_sysctls` against the values init's hardening table (`init_c`, init/init.c) writes.
    pub fn check_min_sysctls(&self, init_c: &str) -> Res<()> {
        for (k, min) in &self.min_sysctls {
            let tag = format!("{{ \"{k}\", \"");
            let v: Option<i64> = init_c.split_once(&tag).and_then(|(_, r)| r.split('"').next()?.parse().ok());
            if v.is_none_or(|v| v < *min) {
                return Err(format!("manifest: init must set {k} >= {min} (init/init.c has {v:?})").into());
            }
        }
        Ok(())
    }
}

/// The auth and account lines of a PAM stack (plus includes, which could pull in more of them), whitespace-normalised.
fn pam_lines(t: &str) -> Vec<String> {
    t.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|w| w.first().is_some_and(|f| ["auth", "account", "@include"].contains(&f.trim_start_matches('-'))))
        .map(|w| w.join(" "))
        .collect()
}

/// The source's manifest and PAM stack against the reviewed ones; returns the manifest to build the image from.
/// `dev` (never a release): differences are warnings and the **source's** manifest is used.
pub fn compare(src: &str, reviewed: &str, src_pam: &str, our_pam: &str, dev: bool) -> Res<Manifest> {
    let mut bad = vec![];
    if src != reviewed {
        bad.push(format!("the NOS source's packaging/manifest.json differs from {REVIEWED}: review the diff, then copy it"));
    }
    if pam_lines(src_pam) != pam_lines(our_pam) {
        bad.push(format!("the NOS source's pam/nos-sshd.pam auth/account lines differ from {PAM}"));
    }
    if !bad.is_empty() {
        if !dev {
            return Err(bad.join("; ").into());
        }
        for b in bad {
            crate::ui::note(&format!("WARNING (dev): {b}"));
        }
    }
    parse(if dev { src } else { reviewed })
}

/// `work` is `<out>/nos`: `nos-build nos` leaves there the manifest and PAM stack of the source it built.
pub fn reviewed(work: &Path, dev: bool) -> Res<Manifest> {
    let read = |p: &Path| fs::read_to_string(p).map_err(|e| format!("{}: {e} (run nos-build nos first)", p.display()));
    compare(&read(&work.join("manifest.json"))?, &read(Path::new(REVIEWED))?, &read(&work.join("nos-sshd.pam"))?, &read(Path::new(PAM))?, dev)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committed() -> String {
        fs::read_to_string(REVIEWED).unwrap()
    }

    fn with(f: impl Fn(&mut Value)) -> Res<Manifest> {
        let mut v: Value = serde_json::from_str(&committed()).unwrap();
        f(&mut v);
        parse(&v.to_string())
    }

    #[test]
    fn committed_manifest() {
        let m = parse(&committed()).unwrap();
        let b = |n: &str| m.binaries.iter().find(|b| b.name == n).unwrap();
        assert_eq!((b("nos-watchdogd").caps, b("nos-watchdogd").mode, b("nos-watchdogd").gid), (0xe1, 0o750, 991));
        assert_eq!(b("nos-sandbox-exec").caps, 1 << 10 | 1 << 12 | 1 << 13 | 1 << 25);
        assert_eq!((b("nos").mode, b("nos").gid, b("nos").caps), (0o2755, 991, 0));
        assert_eq!((b("nos-configd").mode, b("nos-configd").gid), (0o755, 0));
        assert!(m.binaries.iter().any(|b| b.name == "nos-nscd") && !m.binaries.iter().any(|b| b.name == "nos-provision"));
        assert_eq!(m.modules.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["pam_nos.so"]);
        assert_eq!((m.entry_uid, m.entry_argv.join(" ")), (990, "/usr/local/bin/nos-watchdogd --child-gid 991".into()));
        let d = m.dir("/var/lib/nos").unwrap();
        assert_eq!((d.uid, d.gid, d.mode), (990, 991, 0o750));
        assert_eq!(m.dir("/run/nscd").unwrap().gid, 989);
        assert!(m.passwd().contains("nos-nscd:x:989:989:") && m.passwd().contains("nos-wd:x:990:991:NOS:/nonexistent:/bin/false\n"));
        assert_eq!(m.group_lines(), "nos:x:991:\nnos-nscd:x:989:\n");
        let h = m.init_header().unwrap();
        for want in ["#define NOS_CLI_UID 991\n", "{ \"/run/nos\", 990, 991, 01770 },", "{ \"net.ipv4.conf.all.ignore_routes_with_linkdown\", \"1\" },", "\"--child-gid\", \"991\""] {
            assert!(h.contains(want), "{want}\n{h}");
        }
        assert!(m.kernel_symbols.contains(&"CONFIG_MPLS_ROUTING".into()) && m.kernel_symbols.contains(&"CONFIG_MACVLAN".into()));
        assert_eq!(m.build.env, [("AWS_LC_SYS_STATIC".to_string(), "0".to_string())]);
        m.check_min_sysctls(&fs::read_to_string("init/init.c").unwrap()).unwrap();
        assert!(m.check_min_sysctls("{ \"kernel.yama.ptrace_scope\", \"1\" },").is_err());
    }

    /// init with the generated header compiles (host gcc, as the GPT parser test; `-DNOS -DBOOT_TEST` is the boot test's init).
    #[test]
    fn init_compiles_with_the_header() {
        let dir = std::env::temp_dir().join(format!("nos-manifest-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("nos_manifest.h"), parse(&committed()).unwrap().init_header().unwrap()).unwrap();
        for flags in [&["-DNOS"][..], &["-DNOS", "-DBOOT_TEST"], &["-DNOS", "-DDEV"]] {
            let o = std::process::Command::new("gcc").args(["-fsyntax-only", "-Wall", "-Wextra", "-Werror", "-std=gnu11", "-I"]).arg(&dir).args(flags).arg("init/init.c").output()
                .expect("host gcc is required for this test");
            assert!(o.status.success(), "{flags:?}\n{}", String::from_utf8_lossy(&o.stderr));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refusals() {
        assert!(with(|_| {}).is_ok());
        assert!(with(|v| v["extra"] = 1.into()).is_err(), "top-level key");
        assert!(with(|v| v["version"] = 2.into()).is_err());
        assert!(with(|v| v["binaries"]["nos-bgpd"]["caps"] = serde_json::json!(["sys_admin"])).is_err(), "unknown capability");
        assert!(with(|v| v["binaries"]["nos-bgpd"]["setuid"] = true.into()).is_err(), "unknown binary key");
        assert!(with(|v| v["binaries"]["nos-bgpd"]["mode"] = "0755".into()).is_err(), "world-executable capability binary");
        assert!(with(|v| v["users"]["x:y"] = 5.into()).is_err(), "passwd injection");
        assert!(with(|v| v["users"]["nos-x"] = 0.into()).is_err(), "uid 0");
        assert!(with(|v| v["users"]["nos-x"] = 10001.into()).is_err(), "duplicate uid");
        assert!(with(|v| v["users"]["sshd"] = 5.into()).is_err() && with(|v| v["group"]["gid"] = 0.into()).is_err(), "sshd, gid 0");
        assert!(with(|v| v["sysctls"]["a\"b"] = 1.into()).is_err(), "header injection");
        assert!(with(|v| v["build"]["musl"]["new"] = 1.into()).is_err());
        assert!(with(|v| v["files"]["/etc/x"] = serde_json::json!({"copy": "/y"})).is_err());
    }

    #[test]
    fn review_gate() {
        let (m, pam) = (committed(), "auth required pam_nos.so\naccount required pam_nos.so\n");
        let ours = format!("# c\n{}session optional pam_permit.so\n", pam.replace(' ', "  "));
        assert!(compare(&m, &m, pam, &ours, false).is_ok());
        let changed = m.replace("\"nos-logd\": {}", "\"nos-logd\": { \"mode\": \"0700\" }");
        assert!(compare(&changed, &m, pam, &ours, false).is_err());
        let logd = |x: Manifest| x.binaries.iter().find(|b| b.name == "nos-logd").unwrap().mode;
        assert_eq!(logd(compare(&changed, &m, pam, &ours, true).unwrap()), 0o700, "dev builds from the source's manifest");
        assert!(compare(&m, &m, "auth sufficient pam_permit.so\n", &ours, false).is_err());
    }
}
