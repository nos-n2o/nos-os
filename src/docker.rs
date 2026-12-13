//! A build session: one long-lived container, every step issued from the host as `docker exec <argv>`.
//! Nothing is copied into the image and no script runs in it; state lives in the container filesystem
//! (same absolute paths as before, which the reproducible hashes depend on).
use crate::sbom::Res;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub struct Session {
    name: String,
    env: Vec<(String, String)>,
    pub cwd: String,
}

fn abs(p: &str) -> PathBuf {
    let j = std::env::current_dir().unwrap().join(p);
    j.canonicalize().unwrap_or(j)
}

impl Session {
    /// `mounts`: (host path relative to the repo or absolute, container path, read-only). No network, SELinux label off (Fedora).
    pub fn start(image: &str, mounts: &[(&str, &str, bool)]) -> Res<Session> {
        Self::start_as(image, mounts, None)
    }

    /// Like `start`, optionally as `user` (uid:gid): for sessions that write into host-mounted work dirs the host user must be able to delete.
    pub fn start_as(image: &str, mounts: &[(&str, &str, bool)], user: Option<&str>) -> Res<Session> {
        let name = format!("nos-build-{}", std::process::id());
        let mut c = Command::new("docker");
        c.args(["run", "-d", "--rm", "--network", "none", "--security-opt", "label=disable", "--name", &name]);
        if let Some(u) = user {
            c.args(["--user", u]);
        }
        for (h, g, ro) in mounts {
            c.arg("-v").arg(format!("{}:{}{}", abs(h).display(), g, if *ro { ":ro" } else { "" }));
        }
        let ok = c.args([image, "sleep", "infinity"]).stdout(Stdio::null()).status()?.success();
        if !ok {
            return Err("docker run failed".into());
        }
        Ok(Session { name, env: vec![], cwd: "/".into() })
    }

    pub fn unset(&mut self, k: &str) {
        self.env.retain(|(a, _)| a != k);
    }

    pub fn env(&mut self, k: &str, v: &str) {
        self.env.retain(|(a, _)| a != k);
        self.env.push((k.into(), v.into()));
    }

    fn cmd(&self, argv: &[&str], tty_out: bool) -> Command {
        self.cmd_with(argv, tty_out, &[], false)
    }

    /// `over`: per-command env that wins over the session env (the shell's `VAR=x cmd`).
    fn cmd_with(&self, argv: &[&str], tty_out: bool, over: &[(&str, &str)], stdin: bool) -> Command {
        let mut c = Command::new("docker");
        c.arg("exec");
        if stdin {
            c.arg("-i");
        }
        c.args(["-w", &self.cwd]);
        for (k, v) in self.env.iter().filter(|(k, _)| !over.iter().any(|(o, _)| o == k)) {
            c.arg("-e").arg(format!("{k}={v}"));
        }
        for (k, v) in over {
            c.arg("-e").arg(format!("{k}={v}"));
        }
        c.arg(&self.name).args(argv);
        if tty_out {
            c.stdout(crate::ui::out()).stderr(crate::ui::err());
        }
        c
    }

    /// Like `run` but stdout is discarded (noisy configure/make whose output is not interesting; stderr still shows).
    pub fn run_quiet(&self, argv: &[&str]) -> Res<()> {
        crate::ui::log(&format!("+ {} >/dev/null", argv.join(" ")));
        if self.cmd(argv, false).stdout(Stdio::null()).stderr(crate::ui::err()).status()?.success() {
            Ok(())
        } else {
            Err(format!("step failed: {}", argv.join(" ")).into())
        }
    }

    /// The bytes of a file in the container.
    pub fn read_file(&self, path: &str) -> Res<Vec<u8>> {
        let o = self.cmd(&["cat", path], false).output()?;
        if !o.status.success() {
            return Err(format!("cannot read {path} in container").into());
        }
        Ok(o.stdout)
    }

    /// Copy a file out of the container to the host (host-owned result; replaces any previous file).
    pub fn fetch_file(&self, path: &str, dest: &Path) -> Res<()> {
        let _ = std::fs::remove_file(dest);
        std::fs::write(dest, self.read_file(path)?)?;
        Ok(())
    }

    /// Run a step; output goes to the terminal. Fail-fast.
    pub fn run(&self, argv: &[&str]) -> Res<()> {
        crate::ui::log(&format!("+ {}", argv.join(" ")));
        if self.cmd(argv, true).status()?.success() {
            Ok(())
        } else {
            Err(format!("step failed: {}", argv.join(" ")).into())
        }
    }

    pub fn run_env(&self, argv: &[&str], over: &[(&str, &str)]) -> Res<()> {
        crate::ui::log(&format!("+ {} {}", over.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" "), argv.join(" ")));
        if self.cmd_with(argv, true, over, false).status()?.success() {
            Ok(())
        } else {
            Err(format!("step failed: {}", argv.join(" ")).into())
        }
    }

    /// Feed `input` to the command's stdin (the shell's `printf ... | cmd`).
    pub fn run_stdin(&self, argv: &[&str], input: &str) -> Res<()> {
        crate::ui::log(&format!("+ {} < <{} bytes>", argv.join(" "), input.len()));
        let mut c = self.cmd_with(argv, true, &[], true);
        let mut ch = c.stdin(Stdio::piped()).spawn()?;
        ch.stdin.take().unwrap().write_all(input.as_bytes())?;
        if ch.wait()?.success() { Ok(()) } else { Err(format!("step failed: {}", argv.join(" ")).into()) }
    }

    /// Create a file in the container with the given content and mode.
    pub fn write_file(&self, path: &str, content: &str, mode: &str) -> Res<()> {
        self.write_bytes(path, content.as_bytes(), mode)
    }

    pub fn write_bytes(&self, path: &str, content: &[u8], mode: &str) -> Res<()> {
        let mut c = self.cmd_with(&["tee", path], false, &[], true);
        let mut ch = c.stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        ch.stdin.take().unwrap().write_all(content)?;
        if !ch.wait()?.success() {
            return Err(format!("write {path} failed").into());
        }
        self.run(&["chmod", mode, path])
    }

    /// Like `run` but a failure is not an error (the old `|| true`).
    pub fn run_lenient(&self, argv: &[&str]) -> Res<()> {
        crate::ui::log(&format!("+ {}", argv.join(" ")));
        self.cmd(argv, true).status()?;
        Ok(())
    }

    /// Captured stdout+stderr and exit success.
    pub fn capture(&self, argv: &[&str]) -> Res<(String, bool)> {
        let o = self.cmd(argv, false).output()?;
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s += &String::from_utf8_lossy(&o.stderr);
        Ok((s, o.status.success()))
    }

    pub fn out(&self, argv: &[&str]) -> Res<String> {
        let (s, ok) = self.capture(argv)?;
        if ok { Ok(s.trim().to_string()) } else { Err(format!("step failed: {}\n{s}", argv.join(" ")).into()) }
    }

    /// Stream a command's stdout to the host: returns the SHA-256 of the raw stream while writing it compressed with host zstd.
    pub fn stream_hashed_zst(&self, argv: &[&str], dest: &Path) -> Res<String> {
        use sha2::{Digest, Sha256};
        crate::ui::log(&format!("+ {} | zstd > {}", argv.join(" "), dest.display()));
        let mut child = self.cmd(argv, false).stdout(Stdio::piped()).stderr(crate::ui::err()).spawn()?;
        let mut z = Command::new("zstd").args(["-19", "-T1", "-q", "-f", "-o"]).arg(dest).stdin(Stdio::piped()).spawn()?;
        let (mut src, mut zin) = (child.stdout.take().unwrap(), z.stdin.take().unwrap());
        let (mut h, mut buf) = (Sha256::new(), vec![0u8; 1 << 20]);
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            zin.write_all(&buf[..n])?;
        }
        drop(zin);
        if !child.wait()?.success() || !z.wait()?.success() {
            return Err("pack failed".into());
        }
        Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}
