//! Terse progress output: build chatter goes to a log file, the terminal gets one line per step
//! (`  [3/21] bash 5.2.32 ... ok 42s`). `-v` / `NOS_BUILD_VERBOSE=1` streams everything instead.
//! On failure the tail of the log is printed with the log path.
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    process::Stdio,
    sync::Mutex,
    time::Instant,
};

struct St {
    log: Option<File>,
    path: String,
    verbose: bool,
    cur: Option<Instant>,
    gen: u32, // step counter, so a heartbeat thread knows when its step is over
}
static S: Mutex<St> = Mutex::new(St { log: None, path: String::new(), verbose: false, cur: None, gen: 0 });

/// Start logging to `path` (truncated). Commands that never call this keep plain inherited output.
pub fn init(verbose: bool, path: &str) {
    let mut s = S.lock().unwrap();
    if let Some(d) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    s.log = File::create(path).ok();
    s.path = path.into();
    s.verbose = verbose;
}

fn dur(t: Instant) -> String {
    let n = t.elapsed().as_secs();
    if n < 60 { format!("{n}s") } else { format!("{}m{:02}s", n / 60, n % 60) }
}

/// A command line or note: log file normally, terminal when verbose.
pub fn log(line: &str) {
    let mut s = S.lock().unwrap();
    if s.verbose || s.log.is_none() {
        println!("{line}");
    } else if let Some(f) = s.log.as_mut() {
        let _ = writeln!(f, "{line}");
    }
}

fn sink() -> Stdio {
    let s = S.lock().unwrap();
    match (&s.log, s.verbose) {
        (Some(f), false) => f.try_clone().map(Stdio::from).unwrap_or_else(|_| Stdio::inherit()),
        _ => Stdio::inherit(),
    }
}
pub fn out() -> Stdio {
    sink()
}
pub fn err() -> Stdio {
    sink()
}

/// Finish the current step (if any) and start the next one.
pub fn begin(label: &str) {
    end();
    log(&format!("=== {label}"));
    let mut s = S.lock().unwrap();
    s.cur = Some(Instant::now());
    s.gen += 1;
    if !s.verbose && s.log.is_some() {
        print!("  {label} ... ");
        let _ = std::io::stdout().flush();
        // Heartbeat: one dot a minute, so a multi-hour step visibly isn't stuck.
        let g = s.gen;
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            let s = S.lock().unwrap();
            if s.gen != g || s.cur.is_none() {
                return;
            }
            print!(".");
            let _ = std::io::stdout().flush();
        });
    }
}

pub fn end() {
    let mut s = S.lock().unwrap();
    if let Some(t) = s.cur.take() {
        if !s.verbose && s.log.is_some() {
            println!("ok {}", dur(t));
        }
    }
}

/// A message that must be seen even in terse mode (never left glued to an open step line).
pub fn note(msg: &str) {
    let s = S.lock().unwrap();
    if !s.verbose && s.log.is_some() && s.cur.is_some() {
        println!();
    }
    eprintln!("{msg}");
}

/// Mark the current step failed and show the last log lines.
pub fn fail() {
    let mut s = S.lock().unwrap();
    let quiet = !s.verbose && s.log.is_some();
    if let Some(t) = s.cur.take() {
        if quiet {
            println!("FAILED {}", dur(t));
        }
    }
    if quiet {
        let path = s.path.clone();
        if s.log.is_some() {
            let mut raw = Vec::new();
            let _ = File::open(&path).and_then(|mut r| {
                let len = r.metadata()?.len();
                r.seek(SeekFrom::Start(len.saturating_sub(8192)))?;
                r.read_to_end(&mut raw)
            });
            let buf = String::from_utf8_lossy(&raw).into_owned();
            let lines: Vec<&str> = buf.lines().collect();
            eprintln!("--- last log lines ---");
            for l in &lines[lines.len().saturating_sub(25)..] {
                eprintln!("{l}");
            }
            eprintln!("--- full log: {path} (rerun with -v to stream it) ---");
        }
    }
}
