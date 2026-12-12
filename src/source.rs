//! Where Scout's facts come from: the other apps' command-line answers in JSON. Patina hands them
//! over from the apps it links; `scout-cli` runs their command lines. Scout itself reads no process,
//! socket or launchd job, so it holds none of that code.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// One question to one app, answered as the app's `--json` output.
pub trait Source {
    /// `ignition-cli --json`: what starts by itself, Apple's own left out.
    fn startup(&self) -> Result<Value, String>;
    /// `redline-cli --json -n 0`: every process.
    fn processes(&self) -> Result<Value, String>;
    /// `redline-cli --json <pid>`: one process with its files, sockets and threads.
    fn process(&self, pid: i32) -> Result<Value, String>;
    /// `relay-cli --json -n 0`: every connection and listening port.
    fn connections(&self) -> Result<Value, String>;
}

/// The arguments each question becomes, the same for every source.
pub fn startup_args() -> Vec<String> {
    vec!["--json".into()]
}

pub fn processes_args() -> Vec<String> {
    vec!["--json".into(), "-n".into(), "0".into()]
}

pub fn process_args(pid: i32) -> Vec<String> {
    vec!["--json".into(), pid.to_string()]
}

pub fn connections_args() -> Vec<String> {
    vec!["--json".into(), "-n".into(), "0".into()]
}

/// The apps' command lines, found next to `scout-cli` or on the PATH.
pub struct Commands;

impl Commands {
    fn run(name: &str, args: &[String]) -> Result<Value, String> {
        let program = find(name).ok_or(format!(
            "{name} not found: install it next to scout-cli or on the PATH"
        ))?;
        let out = Command::new(&program)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("{name}: {e}"))?;
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr);
            return Err(format!("{name}: {}", why.trim()));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("{name} answered something else: {e}"))
    }
}

impl Source for Commands {
    fn startup(&self) -> Result<Value, String> {
        Self::run("ignition-cli", &startup_args())
    }
    fn processes(&self) -> Result<Value, String> {
        Self::run("redline-cli", &processes_args())
    }
    fn process(&self, pid: i32) -> Result<Value, String> {
        Self::run("redline-cli", &process_args(pid))
    }
    fn connections(&self) -> Result<Value, String> {
        Self::run("relay-cli", &connections_args())
    }
}

/// Next to this program first, so an archive unpacked together works without the PATH.
fn find(name: &str) -> Option<PathBuf> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)));
    let on_path = std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(name))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    beside.into_iter().chain(on_path).find(|p| p.is_file())
}
