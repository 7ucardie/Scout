//! What stands out, across the apps' answers: plain functions over their JSON, so every rule is
//! tested with a fixture and none needs a Mac. A finding says why it stands out and which app shows
//! it; it is something to look at, not a verdict.

use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rule {
    /// A startup item no identified developer signed.
    UnsignedStartup,
    /// A startup item that runs a script, which nobody signs.
    ScriptStartup,
    /// A startup item whose program is gone.
    MissingProgram,
    /// A process that runs from a temporary, downloaded or hidden place.
    OddPlace,
    /// A process outside the system and the Applications folder that listens on every interface.
    ListensEverywhere,
}

impl Rule {
    pub fn key(self) -> &'static str {
        match self {
            Rule::UnsignedStartup => "unsigned_startup",
            Rule::ScriptStartup => "script_startup",
            Rule::MissingProgram => "missing_program",
            Rule::OddPlace => "odd_place",
            Rule::ListensEverywhere => "listens_everywhere",
        }
    }
}

/// How much a finding stands out: 3 stands out, 2 unusual, 1 worth a look.
pub fn level_word(weight: u8) -> &'static str {
    match weight {
        3.. => "stands out",
        2 => "unusual",
        _ => "worth a look",
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub rule: Rule,
    pub weight: u8,
    /// What it is about, by name.
    pub subject: String,
    pub pid: Option<i32>,
    pub path: Option<String>,
    pub why: String,
    /// The app that shows it in full: Ignition, Redline or Relay.
    pub app: &'static str,
    /// The remote addresses its process talks to, as Relay lists them, in order of first sight.
    pub remotes: Vec<String>,
}

/// The apps' answers, each None when that app could not be asked.
#[derive(Default)]
pub struct Facts {
    pub startup: Option<Value>,
    pub processes: Option<Value>,
    pub connections: Option<Value>,
    /// The user's home folder, for Downloads and hidden folders in it.
    pub home: Option<String>,
}

/// Every finding, most standing out first.
pub fn find(f: &Facts) -> Vec<Finding> {
    let procs = list(f.processes.as_ref(), "processes");
    let conns = list(f.connections.as_ref(), "connections");
    let home = f.home.as_deref().unwrap_or("");

    // Per process: how many distinct internet hosts it talks to.
    let mut public: HashMap<i64, Vec<String>> = HashMap::new();
    for c in &conns {
        if str_of(c, "remote_class") == "public"
            && let Some(pid) = c.get("pid").and_then(Value::as_i64)
        {
            let host = c
                .get("remote_host")
                .and_then(Value::as_str)
                .or_else(|| c.get("remote_address").and_then(Value::as_str))
                .unwrap_or("?")
                .to_string();
            let hosts = public.entry(pid).or_default();
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    let talks = |pid: i64| public.get(&pid).map_or(0, Vec::len);
    let mut remotes: HashMap<i64, Vec<String>> = HashMap::new();
    for c in &conns {
        if let (Some(pid), Some(addr)) = (
            c.get("pid").and_then(Value::as_i64),
            c.get("remote_address").and_then(Value::as_str),
        ) && !addr.is_empty()
        {
            let seen = remotes.entry(pid).or_default();
            if !seen.iter().any(|a| a == addr) {
                seen.push(addr.to_string());
            }
        }
    }
    let remotes_of = |pid: i64| remotes.get(&pid).cloned().unwrap_or_default();
    let running: HashMap<&str, i64> = procs
        .iter()
        .filter_map(|p| Some((p.get("path")?.as_str()?, p.get("pid")?.as_i64()?)))
        .filter(|(path, _)| !path.is_empty())
        .collect();

    let mut out = Vec::new();
    for item in list(f.startup.as_ref(), "items") {
        if item.get("apple").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let name = str_of(item, "name").to_string();
        let program = item.get("program").and_then(Value::as_str);
        let signed = str_of(item, "signed_by");
        let missing = item.get("missing").and_then(Value::as_bool) == Some(true);
        let pid = program.and_then(|p| running.get(p).copied());
        let mut why_running = String::new();
        let mut extra = 0;
        if let Some(pid) = pid {
            why_running = format!("; running as pid {pid}");
            let n = talks(pid);
            if n > 0 {
                why_running.push_str(&format!(", talking to {}", hosts_words(n)));
                extra = 1;
            }
        }
        let base = |rule, weight: u8, why: String| Finding {
            rule,
            weight: (weight + extra).min(3),
            subject: name.clone(),
            pid: pid.map(|p| p as i32),
            path: program.map(str::to_string),
            why: format!("{why}{why_running}"),
            app: "Ignition",
            remotes: pid.map(remotes_of).unwrap_or_default(),
        };
        match signed {
            // A missing program cannot be signed: that finding says enough.
            "unsigned" | "unknown" | "" if program.is_some() && !missing => out.push(base(
                Rule::UnsignedStartup,
                2,
                format!(
                    "Starts by itself ({}) and no identified developer signed its program",
                    str_of(item, "starts")
                ),
            )),
            "ad hoc" => out.push(base(
                Rule::UnsignedStartup,
                1,
                "Starts by itself and is signed ad hoc: built on this Mac or by a tool such as Homebrew".into(),
            )),
            "script" => out.push(base(
                Rule::ScriptStartup,
                1,
                "Starts a script by itself: scripts are not signed, so who wrote it cannot be checked".into(),
            )),
            _ => {}
        }
        if missing {
            out.push(base(
                Rule::MissingProgram,
                1,
                "Starts by itself, but its program is gone: left behind by something removed"
                    .into(),
            ));
        }
    }

    for p in &procs {
        let path = str_of(p, "path");
        let Some(pid) = p.get("pid").and_then(Value::as_i64) else {
            continue;
        };
        if let Some((place, weight)) = odd_place(path, home) {
            let n = talks(pid);
            let mut why = format!("Runs from {place}");
            if n > 0 {
                why.push_str(&format!(" and talks to {}", hosts_words(n)));
            }
            out.push(Finding {
                rule: Rule::OddPlace,
                weight: if n > 0 { 3 } else { weight },
                subject: str_of(p, "name").to_string(),
                pid: Some(pid as i32),
                path: Some(path.to_string()),
                why,
                app: "Redline",
                remotes: remotes_of(pid),
            });
        }
    }

    let mut seen_listeners: Vec<(i64, i64)> = Vec::new();
    for c in &conns {
        if !str_of(c, "state").eq_ignore_ascii_case("listen") {
            continue;
        }
        let everywhere = match c.get("local_address") {
            None | Some(Value::Null) => true,
            Some(v) => matches!(v.as_str(), Some("0.0.0.0" | "::")),
        };
        let path = str_of(c, "path");
        let (Some(pid), Some(port)) = (
            c.get("pid").and_then(Value::as_i64),
            c.get("local_port").and_then(Value::as_i64),
        ) else {
            continue;
        };
        if !everywhere || system_or_app(path) || seen_listeners.contains(&(pid, port)) {
            continue;
        }
        seen_listeners.push((pid, port));
        let service = c
            .get("service")
            .and_then(Value::as_str)
            .map_or(String::new(), |s| format!(" ({s})"));
        out.push(Finding {
            rule: Rule::ListensEverywhere,
            weight: if odd_place(path, home).is_some() { 3 } else { 1 },
            subject: str_of(c, "process").to_string(),
            pid: Some(pid as i32),
            path: (!path.is_empty()).then(|| path.to_string()),
            why: format!(
                "Listens on port {port}{service} on every network interface: other machines on the network can connect"
            ),
            app: "Relay",
            remotes: remotes_of(pid),
        });
    }

    out.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.subject.to_lowercase().cmp(&b.subject.to_lowercase()))
    });
    out
}

fn list<'a>(v: Option<&'a Value>, key: &str) -> Vec<&'a Value> {
    v.and_then(|v| v.get(key))
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn hosts_words(n: usize) -> String {
    if n == 1 {
        "1 internet host".into()
    } else {
        format!("{n} internet hosts")
    }
}

/// Folders programs run from all day that start with a dot: tool managers and editors.
const USUAL_HIDDEN: [&str; 24] = [
    ".cargo",
    ".rustup",
    ".local",
    ".npm",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".bun",
    ".deno",
    ".volta",
    ".asdf",
    ".docker",
    ".orbstack",
    ".vscode",
    ".vscode-server",
    ".cursor",
    ".gradle",
    ".m2",
    ".sdkman",
    ".conda",
    ".colima",
    ".lima",
    ".ollama",
    ".claude",
];

/// Where a program has no business running from, and how much that stands out: a temporary or
/// downloaded place, or a hidden folder that is not one of the usual tool managers.
pub fn odd_place(path: &str, home: &str) -> Option<(String, u8)> {
    if path.is_empty() {
        return None;
    }
    for tmp in ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"] {
        if path.starts_with(tmp) {
            return Some(("a temporary folder".into(), 2));
        }
    }
    if path.starts_with("/var/folders/") || path.starts_with("/private/var/folders/") {
        // Where apps unpack updates and helpers: often fine, worth a look.
        return Some(("a per-user temporary folder".into(), 1));
    }
    if !home.is_empty() {
        let downloads = format!("{}/Downloads/", home.trim_end_matches('/'));
        if path.starts_with(&downloads) {
            return Some(("the Downloads folder".into(), 2));
        }
    }
    let dirs: Vec<&str> = path.split('/').collect();
    let dirs = &dirs[..dirs.len().saturating_sub(1)];
    if let Some(hidden) = dirs
        .iter()
        .find(|d| d.starts_with('.') && d.len() > 1 && !USUAL_HIDDEN.contains(d))
    {
        return Some((format!("a hidden folder ({hidden})"), 1));
    }
    None
}

/// Part of macOS or an app in the Applications folder.
pub fn system_or_app(path: &str) -> bool {
    [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Applications/",
        "/Library/Apple/",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HOME: &str = "/Users/me";

    fn facts() -> Facts {
        Facts {
            startup: Some(json!({"items": [
                {"name": "com.acme.sync", "program": "/Applications/Acme.app/Contents/MacOS/sync", "signed_by": "Acme Inc. (ACME)", "starts": "at login", "apple": false, "missing": false},
                {"name": "com.update.agent", "program": "/Users/me/.updater/agent", "signed_by": "unsigned", "starts": "every 1 h", "apple": false, "missing": false},
                {"name": "com.brew.thing", "program": "/opt/homebrew/bin/thing", "signed_by": "ad hoc", "starts": "at login", "apple": false, "missing": false},
                {"name": "backup.sh", "program": "/Users/me/bin/backup.sh", "signed_by": "script", "starts": "daily at 03:15", "apple": false, "missing": false},
                {"name": "com.old.helper", "program": "/Library/Old/helper", "signed_by": "", "starts": "at boot", "apple": false, "missing": true},
                {"name": "com.apple.x", "program": "/usr/libexec/x", "signed_by": "unsigned", "apple": true}
            ]})),
            processes: Some(json!({"processes": [
                {"pid": 100, "name": "agent", "path": "/Users/me/.updater/agent"},
                {"pid": 200, "name": "installer", "path": "/Users/me/Downloads/Setup.app/Contents/MacOS/installer"},
                {"pid": 300, "name": "cargo", "path": "/Users/me/.cargo/bin/cargo"},
                {"pid": 400, "name": "Safari", "path": "/Applications/Safari.app/Contents/MacOS/Safari"},
                {"pid": 500, "name": "x", "path": "/private/tmp/x"},
                {"pid": 600, "name": "other", "path": ""}
            ]})),
            connections: Some(json!({"connections": [
                {"pid": 100, "process": "agent", "path": "/Users/me/.updater/agent", "state": "Established", "remote_class": "public", "remote_address": "203.0.113.9", "remote_host": "c2.example.net"},
                {"pid": 100, "process": "agent", "path": "/Users/me/.updater/agent", "state": "Established", "remote_class": "public", "remote_address": "203.0.113.9", "remote_host": "c2.example.net"},
                {"pid": 400, "process": "Safari", "path": "/Applications/Safari.app/Contents/MacOS/Safari", "state": "Established", "remote_class": "public", "remote_address": "198.51.100.1"},
                {"pid": 700, "process": "devserver", "path": "/Users/me/code/app/node", "state": "Listen", "local_address": null, "local_port": 3000, "service": "http-alt"},
                {"pid": 700, "process": "devserver", "path": "/Users/me/code/app/node", "state": "Listen", "local_address": "::", "local_port": 3000},
                {"pid": 800, "process": "postgres", "path": "/usr/local/bin/postgres", "state": "Listen", "local_address": "127.0.0.1", "local_port": 5432},
                {"pid": 400, "process": "Safari", "path": "/Applications/Safari.app/Contents/MacOS/Safari", "state": "Listen", "local_address": "0.0.0.0", "local_port": 9999},
                {"pid": 500, "process": "x", "path": "/private/tmp/x", "state": "Listen", "local_address": "0.0.0.0", "local_port": 4444}
            ]})),
            home: Some(HOME.into()),
        }
    }

    fn by(found: &[Finding], rule: Rule, subject: &str) -> Finding {
        found
            .iter()
            .find(|f| f.rule == rule && f.subject == subject)
            .unwrap_or_else(|| panic!("no {rule:?} for {subject} in {found:#?}"))
            .clone()
    }

    #[test]
    fn startup_items_signed_by_nobody_known() {
        let found = find(&facts());
        let agent = by(&found, Rule::UnsignedStartup, "com.update.agent");
        // Unsigned, running, and talking to the internet: stands out.
        assert_eq!(agent.weight, 3);
        assert_eq!(agent.pid, Some(100));
        assert!(
            agent
                .why
                .contains("running as pid 100, talking to 1 internet host"),
            "{}",
            agent.why
        );
        assert_eq!(
            by(&found, Rule::UnsignedStartup, "com.brew.thing").weight,
            1
        );
        assert_eq!(by(&found, Rule::ScriptStartup, "backup.sh").weight, 1);
        assert_eq!(
            by(&found, Rule::MissingProgram, "com.old.helper").app,
            "Ignition"
        );
        assert_eq!(
            found
                .iter()
                .filter(|f| f.subject == "com.old.helper")
                .count(),
            1
        );
        assert!(
            !found
                .iter()
                .any(|f| f.subject == "com.acme.sync" || f.subject == "com.apple.x")
        );
    }

    #[test]
    fn processes_in_odd_places() {
        let found = find(&facts());
        assert_eq!(by(&found, Rule::OddPlace, "installer").weight, 2);
        assert!(
            by(&found, Rule::OddPlace, "installer")
                .why
                .contains("Downloads")
        );
        // A hidden folder and internet traffic: stands out.
        let agent = by(&found, Rule::OddPlace, "agent");
        assert_eq!(agent.weight, 3);
        assert!(agent.why.contains(".updater") && agent.why.contains("1 internet host"));
        assert_eq!(by(&found, Rule::OddPlace, "x").weight, 2);
        assert!(
            !found
                .iter()
                .any(|f| f.subject == "cargo" || f.subject == "Safari" && f.rule == Rule::OddPlace)
        );
        assert!(!found.iter().any(|f| f.subject == "other"));
    }

    #[test]
    fn listeners_on_every_interface() {
        let found = find(&facts());
        let dev = by(&found, Rule::ListensEverywhere, "devserver");
        assert_eq!(dev.weight, 1);
        assert!(dev.why.contains("port 3000 (http-alt)"), "{}", dev.why);
        // Once per process and port, though nettop lists IPv4 and IPv6 apart.
        assert_eq!(found.iter().filter(|f| f.subject == "devserver").count(), 1);
        // From a temporary folder it stands out.
        assert_eq!(by(&found, Rule::ListensEverywhere, "x").weight, 3);
        // Loopback only, or an app in Applications: not listed.
        assert!(!found.iter().any(|f| f.subject == "postgres"));
        assert!(
            !found
                .iter()
                .any(|f| f.rule == Rule::ListensEverywhere && f.subject == "Safari")
        );
    }

    #[test]
    fn a_finding_knows_the_addresses_its_process_talks_to() {
        let found = find(&facts());
        // Twice in Relay's list, once here.
        assert_eq!(
            by(&found, Rule::UnsignedStartup, "com.update.agent").remotes,
            ["203.0.113.9"]
        );
        assert_eq!(by(&found, Rule::OddPlace, "agent").remotes, ["203.0.113.9"]);
        assert!(by(&found, Rule::OddPlace, "installer").remotes.is_empty());
        assert!(
            by(&found, Rule::ScriptStartup, "backup.sh")
                .remotes
                .is_empty()
        );
    }

    #[test]
    fn most_standing_out_first_and_nothing_without_facts() {
        let found = find(&facts());
        assert!(found.windows(2).all(|w| w[0].weight >= w[1].weight));
        assert_eq!(found[0].weight, 3);
        assert!(find(&Facts::default()).is_empty());
    }

    #[test]
    fn places() {
        assert_eq!(odd_place("/tmp/a", HOME).unwrap().1, 2);
        assert_eq!(odd_place("/private/var/folders/x/T/a", HOME).unwrap().1, 1);
        assert_eq!(odd_place("/Users/me/Downloads/a", HOME).unwrap().1, 2);
        assert_eq!(odd_place("/Users/me/.hidden/a", HOME).unwrap().1, 1);
        assert!(odd_place("/Users/me/.cargo/bin/rg", HOME).is_none());
        assert!(
            odd_place("/Users/me/code/.git", HOME).is_none(),
            "a dot file itself is no folder"
        );
        assert!(odd_place("", HOME).is_none());
        assert!(system_or_app("/usr/sbin/sshd") && !system_or_app("/usr2/x"));
        assert_eq!(level_word(3), "stands out");
        assert_eq!(level_word(0), "worth a look");
        assert_eq!(Rule::OddPlace.key(), "odd_place");
    }
}
