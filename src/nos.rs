//! Build the NOS workspace (../nos) with the image's Rust, offline (docs/rust.md). The dependencies are vendored on the host
//! (`cargo vendor`, the only network step) into <out>/nos/vendor; the build runs in nos-os-buildenv with --network none and the
//! sources mounted read-only. Result: <out>/nos/target/release/.
use crate::{docker::Session, sbom::Res, ui};
use std::{fs, os::unix::fs::MetadataExt, process::Command};

pub fn build(out: &str, src: &str, pkgs: &[String], dynamic: bool) -> Res<()> {
    let src = fs::canonicalize(src).map_err(|e| format!("NOS source {src}: {e}"))?;
    let work = format!("{out}/nos");
    fs::create_dir_all(&work)?;
    let work = fs::canonicalize(&work)?;
    ui::begin("nos: cargo vendor on the host");
    let _ = fs::remove_dir_all(work.join("vendor")); // a stale, already patched vendor tree would survive otherwise
    let o = Command::new("cargo").args(["vendor", "--locked"]).arg(work.join("vendor")).current_dir(&src).stderr(ui::err()).output()?;
    if !o.status.success() { return Err("cargo vendor failed in the NOS source".into()); }
    fs::write(work.join("config.toml"), "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[source.vendored-sources]\ndirectory = \"/work/vendor\"\n[net]\noffline = true\n")?;
    let mut src = src;
    if dynamic {
        ui::begin("nos: every library crate becomes a shared object (patched copy of the sources + vendor)");
        let copy = work.join("src");
        let _ = fs::remove_dir_all(&copy);
        fs::create_dir_all(&copy)?;
        for e in fs::read_dir(&src)? {
            let n = e?.file_name();
            if ![".git", "target", ".codegraph", ".rtk", ".claude"].contains(&n.to_string_lossy().as_ref()) {
                let st = Command::new("cp").arg("-a").arg(src.join(&n)).arg(&copy).status()?;
                if !st.success() { return Err("copy NOS sources failed".into()); }
            }
        }
        let mut n = 0;
        for (root, vendored) in [(work.join("vendor"), true), (copy.clone(), false), (copy.join("tools"), false)] {
            for e in fs::read_dir(&root)? {
                let d = e?.path();
                if d.join("Cargo.toml").is_file() && dylibify(&d, vendored)? {
                    n += 1;
                }
            }
        }
        // aws-lc-sys: a Rust dylib cannot export the C symbols of its static library (rustc's version script hides everything that is
        // not a Rust export), so rustls and aws-lc-rs, in other .so files, could not resolve them. Make the C library a real shared
        // object instead: after cc built the static archive, link it whole into lib<name>.so and link that dynamically.
        let cb = work.join("vendor/aws-lc-sys/builder/cc_builder.rs");
        if let Ok(s) = fs::read_to_string(&cb) {
            let needle = "        cc_build.compile(&lib_name);\n";
            if s.matches(needle).count() != 1 { return Err("aws-lc-sys builder changed: update the shared-library patch in src/nos.rs".into()); }
            let patch = concat!(
                "        if std::env::var_os(\"NOS_AWS_LC_SHARED\").is_some() {\n",
                "            cc_build.cargo_metadata(false);\n",
                "            cc_build.compile(&lib_name);\n",
                "            let a = self.out_dir.join(format!(\"lib{lib_name}.a\"));\n",
                "            let so = self.out_dir.join(format!(\"lib{lib_name}.so\"));\n",
                "            let st = std::process::Command::new(std::env::var(\"CC\").unwrap_or_else(|_| \"cc\".into()))\n",
                "                .args([\"-shared\", \"-o\"]).arg(&so).arg(format!(\"-Wl,-soname,lib{lib_name}.so\")).arg(\"-Wl,--whole-archive\").arg(&a).arg(\"-Wl,--no-whole-archive\").status().unwrap();\n",
                "            assert!(st.success());\n",
                "            println!(\"cargo:rustc-link-search=native={}\", self.out_dir.display());\n",
                "            println!(\"cargo:rustc-link-lib=dylib={lib_name}\");\n",
                "            return;\n",
                "        }\n",
            );
            fs::write(&cb, s.replace(needle, &format!("{patch}{needle}")))?;
        }
        // nos-restd's jemalloc global allocator: with every crate a shared object, each one gets its own __rust_alloc shim and memory allocated through
        // one is freed through another (jemalloc then segfaults on a foreign pointer). The dynamic image uses musl's malloc for restd instead.
        let rm = copy.join("rest/src/main.rs");
        let t = fs::read_to_string(&rm)?;
        let needle = "#[cfg(not(feature = \"dhat-heap\"))]\n#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;";
        if t.matches(needle).count() != 1 { return Err("nos-restd's allocator declaration changed: update the patch in src/nos.rs".into()); }
        fs::write(&rm, t.replace(needle, "// (dynamic build: system allocator)"))?;
        // registry/vendored crates are assumed immutable by cargo: drop its cached results for the one whose build script we patched
        for sub in ["build", ".fingerprint"] {
            if let Ok(rd) = fs::read_dir(work.join(format!("target-dyn/release/{sub}"))) {
                for e in rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("aws-lc-sys-")) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
        println!("  {n} crates patched");
        src = copy;
    }
    let m = fs::metadata(".")?;
    let (s_, w_) = (src.to_string_lossy().into_owned(), work.to_string_lossy().into_owned());
    crate::fetch::fetch("sbom/rootfs.cdx.json", "cache")?;
    let mut s = Session::start_as("nos-os-buildenv", &[(&s_, "/nos", true), (&w_, "/work", false), ("cache", "/cache", true)], Some(&format!("{}:{}", m.uid(), m.gid())))?;
    s.env("HOME", "/tmp");
    // nos-pam (pam_nos.so) links -lpam: the same Linux-PAM the rootfs ships, built here into the work dir
    ui::begin("nos: linux-pam");
    crate::boot::linux_pam(&mut s, "/work/pam-src", "/work/pam")?;
    s.env("LIBRARY_PATH", "/work/pam/lib");
    if dynamic {
        s.env("NOS_AWS_LC_SHARED", "1"); // read by the patched aws-lc-sys build script
        // ponytail: libstd is a shared object built with unwinding, and rustc refuses to link it into a panic=abort crate (NOS's release profile sets abort,
        // #419): the dynamic build unwinds. A panic in a daemon task then no longer takes the process down; the static build keeps abort.
        s.env("CARGO_PROFILE_RELEASE_PANIC", "unwind");
    }
    s.env("CARGO_TARGET_DIR", if dynamic { "/work/target-dyn" } else { "/work/target" });
    s.cwd = "/nos".into();
    ui::begin("nos: cargo build --release (offline)");
    let mut a = vec!["cargo", "build", "--release", "--offline", "--locked", "--config", "/work/config.toml"];
    // nos-nss is a glibc NSS module, useless on musl.
    if pkgs.is_empty() {
        a.extend(["--workspace", "--exclude", "nos-e2e", "--exclude", "nos-provision", "--exclude", "nos-nss"]);
    }
    for p in pkgs {
        a.extend(["-p", p]);
    }
    s.run(&a)?;
    if dynamic {
        // the C shared objects the build scripts made (libaws_lc_*_crypto.so) sit in build/*/out: put them next to the Rust ones
        for so in s.out(&["find", "/work/target-dyn/release/build", "-name", "libaws_lc_*_crypto.so"])?.lines() {
            s.run(&["cp", "-f", so, "/work/target-dyn/release/deps/"])?;
        }
    }
    ui::end();
    println!("nos: built, binaries in {out}/nos/{}/release", if dynamic { "target-dyn" } else { "target" });
    Ok(())
}

/// Make the library of the crate in `d` a dylib (so binaries link it dynamically with -C prefer-dynamic). `vendored`: the crate comes
/// from `cargo vendor`, so its .cargo-checksum.json must stop listing file hashes. Proc-macros and crates without a library are left alone.
fn dylibify(d: &std::path::Path, vendored: bool) -> Res<bool> {
    let f = d.join("Cargo.toml");
    let t = fs::read_to_string(&f)?;
    if t.contains("proc-macro = true") || t.contains("proc_macro = true") || t.contains("crate-type") {
        return Ok(false);
    }
    let lib_rs = t.split("[lib]").nth(1).and_then(|s| s.lines().skip(1).take_while(|l| !l.starts_with('[')).find_map(|l| l.trim().strip_prefix("path = \"").and_then(|p| p.strip_suffix('"')).map(String::from))).unwrap_or("src/lib.rs".into());
    // A dylib needs std (panic handler, unwinding) and every crate used by several dylibs must itself be a dylib ("only shows up once"),
    // so crates that can be no_std get `extern crate std as __nos_std;` appended.
    let src_f = d.join(&lib_rs);
    if let Ok(s) = fs::read_to_string(&src_f) {
        if s.contains("no_std") {
            // aliased so it cannot clash with the crate's own `extern crate core as std`
            fs::write(&src_f, s + "\n#[allow(unused_extern_crates)]\nextern crate std as __nos_std;\n")?;
        }
    }
    let out = if let Some(i) = t.lines().position(|l| l.trim() == "[lib]") {
        let mut v: Vec<&str> = t.lines().collect();
        v.insert(i + 1, "crate-type = [\"dylib\"]");
        v.join("\n") + "\n"
    } else if d.join("src/lib.rs").is_file() {
        format!("{t}\n[lib]\ncrate-type = [\"dylib\"]\n")
    } else {
        return Ok(false);
    };
    fs::write(&f, out)?;
    let ck = d.join(".cargo-checksum.json");
    if vendored && ck.is_file() {
        let mut j: serde_json::Value = serde_json::from_str(&fs::read_to_string(&ck)?)?;
        j["files"] = serde_json::json!({});
        fs::write(&ck, j.to_string())?;
    }
    Ok(true)
}
