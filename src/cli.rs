//! `scout-cli`: what stands out on this Mac, and Follow for one process, on the command line. It
//! only reads: it never stops, pauses or blocks anything.

use crate::findings::{self, Compared, Facts, Finding, Rule, level_word};
use crate::follow::{self, Event};
use crate::source::{Commands, Source};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const HELP: &str = "\
scout-cli: what stands out on this Mac

Usage: scout-cli [options]
       scout-cli --follow PID [--seconds N] [--json]

Without an option it lists what stands out across startup items (Ignition), processes
(Redline) and connections (Relay): unsigned items that start by themselves, programs running
from temporary, downloaded or hidden places, listeners on every interface, shells started by
a runtime such as node or python. Each says why and which app shows it in full. It is a tool to look with, not an antivirus.

  --unusual        only what is unusual or stands out
  -n, --top N      how many rows (default 0: all)
  --hashes FILE    also compare the programs that run or start by themselves with the SHA-256
                   hashes in FILE, such as a threat bulletin's list; it does not scan the disk
  --follow PID     watch one process and print what is new: connections, listening ports,
                   child processes, opened files, startup items that appear
  --seconds N      stop following after N seconds (default: until Ctrl-C or the process ends)
  --json           JSON (findings) or JSON lines (follow)
  -h, --help       this help
  -V, --version    the version

It asks ignition-cli, redline-cli and relay-cli, next to it or on the PATH, and reads only:
metadata, never the contents of traffic or files. Only --hashes reads files: the programs, to
hash them here. Nothing is sent anywhere.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    pub follow: Option<i32>,
    pub seconds: Option<u64>,
    /// A file with SHA-256 hashes to look for.
    pub hashes: Option<String>,
    pub unusual: bool,
    /// 0 is every row.
    pub top: usize,
    pub json: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Opts),
    Help,
    Version,
}

pub fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut o = Opts {
        follow: None,
        seconds: None,
        hashes: None,
        unusual: false,
        top: 0,
        json: false,
    };
    let mut it = args.iter();
    let num = |opt: &str, v: Option<&String>| -> Result<u64, String> {
        let v = v.ok_or(format!("{opt} needs a number"))?;
        v.parse()
            .map_err(|_| format!("{opt} needs a number, not {v:?}"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "--unusual" => o.unusual = true,
            "--json" => o.json = true,
            "-n" | "--top" => o.top = num(a, it.next())? as usize,
            "--seconds" => o.seconds = Some(num(a, it.next())?),
            "--hashes" => o.hashes = Some(it.next().ok_or("--hashes needs a file")?.clone()),
            "--follow" => {
                let pid = num(a, it.next())?;
                o.follow = Some(i32::try_from(pid).map_err(|_| "--follow needs a pid")?);
            }
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    if o.seconds.is_some() && o.follow.is_none() {
        return Err("--seconds goes with --follow".into());
    }
    if o.hashes.is_some() && o.follow.is_some() {
        return Err("--hashes does not go with --follow".into());
    }
    Ok(Parsed::Run(o))
}

/// The hashes in the file `--hashes` names. A file without one is a mistake, not a clean result.
fn read_hashes(file: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let hashes = findings::hashes_in(&text);
    if hashes.is_empty() {
        return Err(format!("{file} holds no SHA-256 hash"));
    }
    Ok(hashes)
}

/// The SHA-256 of a file, read in pieces: a program can be hundreds of megabytes.
fn sha256(path: &str) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 1 << 16];
    loop {
        match file.read(&mut buf).ok()? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse(&args) {
        Ok(Parsed::Run(o)) => o,
        Ok(Parsed::Help) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("scout-cli {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("scout-cli: {e}\nTry scout-cli --help.");
            return ExitCode::from(2);
        }
    };
    let result = match opts.follow {
        Some(pid) => follow_loop(&Commands, pid, &opts, &mut std::io::stdout()),
        None => opts
            .hashes
            .as_deref()
            .map_or(Ok(Vec::new()), read_hashes)
            .and_then(|hashes| {
                let (out, missing) = report(&Commands, &opts, &hashes);
                for m in missing {
                    eprintln!("scout-cli: {m}");
                }
                std::io::stdout()
                    .write_all(out.as_bytes())
                    .map_err(|e| e.to_string())
            }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("scout-cli: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The findings for these arguments, for a host that serves them from its own process: Patina's
/// MCP server, with its own `Source`. Follow streams and is for a terminal.
pub fn output(source: &dyn Source, args: &[String]) -> Result<String, String> {
    match parse(args)? {
        Parsed::Run(o) if o.hashes.is_some() => {
            Err("--hashes reads a file; it is for a terminal".into())
        }
        Parsed::Run(o) if o.follow.is_none() => Ok(report(source, &o, &[]).0),
        Parsed::Run(_) => Err("follow streams; it is for a terminal".into()),
        Parsed::Help | Parsed::Version => Err("help and version are for the terminal".into()),
    }
}

/// The findings as text or JSON, and a line for each app that could not be asked. `hashes` are the
/// ones to look for; none skips that.
pub fn report(source: &dyn Source, o: &Opts, hashes: &[String]) -> (String, Vec<String>) {
    let mut missing = Vec::new();
    let mut ask = |r: Result<serde_json::Value, String>| match r {
        Ok(v) => Some(v),
        Err(e) => {
            missing.push(e);
            None
        }
    };
    let facts = Facts {
        startup: ask(source.startup()),
        processes: ask(source.processes()),
        connections: ask(source.connections()),
        home: std::env::var("HOME").ok(),
    };
    let mut found = findings::find(&facts);
    let compared = (!hashes.is_empty()).then(|| {
        let mut c = findings::known_hashes(&facts, hashes, &sha256);
        found.append(&mut c.found);
        findings::sort(&mut found);
        c
    });
    // Scout asking would otherwise find itself, wherever it was unpacked.
    let me = std::process::id() as i32;
    found.retain(|f| f.pid != Some(me));
    if o.unusual {
        found.retain(|f| f.weight >= 2);
    }
    if o.top > 0 {
        found.truncate(o.top);
    }
    let out = if o.json {
        json(&found, &missing, compared.as_ref())
    } else {
        let mut out = text(&found, &missing);
        if let Some(c) = &compared {
            out.push_str(&compared_words(c, hashes.len(), &found));
        }
        out
    };
    (out, missing)
}

/// What comparing hashes covered. "No match" is only about the files it read, so it says which.
fn compared_words(c: &Compared, hashes: usize, found: &[Finding]) -> String {
    let hits = found.iter().filter(|f| f.rule == Rule::KnownHash).count();
    let mut out = format!(
        "Hashes from your list: {hashes}. Programs compared: {}. Matches: {hits}.",
        c.programs
    );
    if c.unread > 0 {
        out.push_str(&format!(" Could not be read: {}.", c.unread));
    }
    out.push_str(
        " Only programs that run or start by themselves: not the rest of the disk, nor a script a runtime runs.\n",
    );
    out
}

pub fn text(found: &[Finding], missing: &[String]) -> String {
    let mut out = String::new();
    if found.is_empty() {
        out.push_str("Nothing stands out.\n");
    } else {
        let rows: Vec<[String; 4]> = found
            .iter()
            .map(|f| {
                let what = match f.pid {
                    Some(pid) => format!("{} (pid {pid})", f.subject),
                    None => f.subject.clone(),
                };
                [
                    level_word(f.weight).into(),
                    what,
                    f.why.clone(),
                    f.app.into(),
                ]
            })
            .collect();
        out.push_str(&table(&["LEVEL", "WHAT", "WHY", "SEE IN"], &rows));
    }
    if !missing.is_empty() {
        out.push_str(&format!(
            "Not everything could be asked ({}), so this is not the whole picture.\n",
            missing.len()
        ));
    }
    out
}

pub fn json(found: &[Finding], missing: &[String], compared: Option<&Compared>) -> String {
    let list: Vec<serde_json::Value> = found
        .iter()
        .map(|f| {
            serde_json::json!({
                "rule": f.rule.key(),
                "level": level_word(f.weight),
                "weight": f.weight,
                "subject": f.subject,
                "pid": f.pid,
                "path": f.path,
                "why": f.why,
                "app": f.app,
            })
        })
        .collect();
    let mut v = serde_json::json!({"findings": list, "not_asked": missing});
    if let Some(c) = compared {
        v["hashes"] = serde_json::json!({"programs": c.programs, "unread": c.unread});
    }
    format!("{v}\n")
}

/// Looks every two seconds; startup items, which take longer to read, every fifteen.
pub fn follow_loop(
    source: &dyn Source,
    pid: i32,
    o: &Opts,
    out: &mut dyn Write,
) -> Result<(), String> {
    let look = || {
        follow::snapshot(
            pid,
            source.process(pid).ok().as_ref(),
            source.processes().ok().as_ref(),
        )
    };
    let name = source
        .process(pid)
        .ok()
        .and_then(|d| d["process"]["name"].as_str().map(String::from))
        .unwrap_or_else(|| pid.to_string());
    let mut last = look();
    let say = |out: &mut dyn Write, line: String| {
        writeln!(out, "{line}")
            .and_then(|_| out.flush())
            .map_err(|e| e.to_string())
    };
    if !last.alive {
        return Err(format!("no process {pid}"));
    }
    if !o.json {
        say(
            out,
            format!("{} Ctrl-C stops.", follow::summary(&name, pid, &last)),
        )?;
    }
    let started = Instant::now();
    let mut startup = source.startup().ok();
    let mut startup_at = Instant::now();
    loop {
        if o.seconds
            .is_some_and(|s| started.elapsed() >= Duration::from_secs(s))
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
        let now = look();
        let mut events = follow::diff(&last, &now);
        if startup_at.elapsed() >= Duration::from_secs(15) {
            let fresh = source.startup().ok();
            events.extend(follow::new_startup_items(startup.as_ref(), fresh.as_ref()));
            if fresh.is_some() {
                startup = fresh;
            }
            startup_at = Instant::now();
        }
        let at = unix_now();
        for e in &events {
            let line = if o.json {
                e.json(at, pid).to_string()
            } else {
                format!("{}  {}", clock(at), e.text())
            };
            say(out, line)?;
        }
        if events.contains(&Event::Gone) {
            return Ok(());
        }
        last = now;
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// "14:03:22" in UTC: the JSON lines carry the exact time.
fn clock(secs: i64) -> String {
    let s = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

/// Columns padded to the widest cell, left-aligned.
fn table<const N: usize>(head: &[&str; N], rows: &[[String; N]]) -> String {
    let mut width = head.map(|h| h.chars().count());
    for row in rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut s = String::new();
        for (c, cell) in cells.iter().enumerate() {
            if c > 0 {
                s.push_str("  ");
            }
            s.push_str(cell);
            s.push_str(&" ".repeat(width[c] - cell.chars().count()));
        }
        s.truncate(s.trim_end().len());
        s.push('\n');
        s
    };
    let mut out = line(head.to_vec());
    for row in rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::cell::Cell;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_options() {
        let Parsed::Run(o) = parse(&args("")).unwrap() else {
            panic!()
        };
        assert_eq!(
            (o.follow, o.unusual, o.top, o.json),
            (None, false, 0, false)
        );
        let Parsed::Run(o) = parse(&args("--follow 42 --seconds 10 --json")).unwrap() else {
            panic!()
        };
        assert_eq!((o.follow, o.seconds, o.json), (Some(42), Some(10), true));
        assert_eq!(parse(&args("-V")).unwrap(), Parsed::Version);
        for bad in [
            "--seconds 3",
            "--follow",
            "--follow x",
            "--follow 99999999999",
            "--kill 4",
            "--hashes",
            "--hashes x --follow 4",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    /// A Mac in JSON: one unsigned agent that runs and talks to the internet; Relay missing.
    struct Fake {
        looks: Cell<u32>,
    }

    impl Source for Fake {
        fn startup(&self) -> Result<Value, String> {
            Ok(
                json!({"items": [{"id": "a", "name": "com.update.agent", "program": "/Users/me/.updater/agent", "signed_by": "unsigned", "starts": "every 1 h", "apple": false, "missing": false}]}),
            )
        }
        fn processes(&self) -> Result<Value, String> {
            let n = self.looks.get();
            let mut list = vec![
                json!({"pid": 42, "ppid": 1, "name": "agent", "path": "/Users/me/.updater/agent"}),
            ];
            // After the third look at the process: a child it started meanwhile.
            if n >= 3 {
                list.push(json!({"pid": 43, "ppid": 42, "name": "curl", "path": "/usr/bin/curl"}));
            }
            Ok(json!({"processes": list}))
        }
        fn process(&self, pid: i32) -> Result<Value, String> {
            let n = self.looks.get();
            self.looks.set(n + 1);
            if n >= 4 {
                return Err(format!("no process {pid}"));
            }
            let sockets = if n >= 2 {
                json!([{"proto": "TCP", "local": "192.0.2.5:1", "remote": "203.0.113.9:443", "state": "ESTABLISHED"}])
            } else {
                json!([])
            };
            Ok(
                json!({"process": {"pid": pid, "name": "agent"}, "readable": true, "files": [], "sockets": sockets}),
            )
        }
        fn connections(&self) -> Result<Value, String> {
            Err("relay-cli not found".into())
        }
    }

    #[test]
    fn reports_findings_and_what_could_not_be_asked() {
        let fake = Fake {
            looks: Cell::new(0),
        };
        let o = Opts {
            follow: None,
            seconds: None,
            hashes: None,
            unusual: false,
            top: 0,
            json: false,
        };
        // An AI tool cannot make Scout read a file it names.
        assert!(output(&fake, &args("--hashes /etc/hosts")).is_err());
        let (out, missing) = report(&fake, &o, &[]);
        assert_eq!(missing, ["relay-cli not found"]);
        assert!(out.starts_with("LEVEL"), "{out}");
        assert!(
            out.contains("com.update.agent") && out.contains("Ignition"),
            "{out}"
        );
        assert!(out.contains("not the whole picture"));
        let j = output(&fake, &args("--json")).unwrap();
        let v: Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["not_asked"][0], "relay-cli not found");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "unsigned_startup")
        );
        assert!(output(&fake, &args("--follow 42")).is_err());
        assert_eq!(text(&[], &[]), "Nothing stands out.\n");
        // This test's own program is on the list, and matches by its real hash.
        let me = std::env::current_exe().unwrap();
        let hash = sha256(me.to_str().unwrap()).unwrap();
        assert_eq!(findings::hashes_in(&hash), [hash.as_str()]);
        assert_eq!(sha256("/nonexistent"), None);
    }

    #[test]
    fn follows_until_the_process_ends() {
        let fake = Fake {
            looks: Cell::new(0),
        };
        let o = Opts {
            follow: Some(42),
            seconds: None,
            hashes: None,
            unusual: false,
            top: 0,
            json: true,
        };
        let mut out = Vec::new();
        follow_loop(&fake, 42, &o, &mut out).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let kinds: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["connection", "child", "gone"], "{lines:?}");
        assert_eq!(lines[0]["remote"], "203.0.113.9:443");
        assert_eq!(lines[1]["name"], "curl");
    }

    #[test]
    fn clock_is_utc() {
        assert_eq!(clock(3661), "01:01:01");
        assert_eq!(clock(86_400 + 59), "00:00:59");
    }
}
