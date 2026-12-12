//! Follow: watch one process you do not trust and say what is new each time it is looked at:
//! connections, listening ports, child processes, open files, and startup items that appear.
//! Metadata only, as Redline and Ignition give it: never the contents of traffic or files.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One look at the followed process.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub alive: bool,
    /// False for another user's process, which only root may look into.
    pub readable: bool,
    pub children: BTreeMap<i32, String>,
    pub files: BTreeSet<String>,
    /// Protocol, local address, remote address; remote empty for a listener.
    pub sockets: BTreeSet<(String, String, String)>,
}

/// From `redline-cli --json <pid>` and `redline-cli --json -n 0`.
pub fn snapshot(pid: i32, detail: Option<&Value>, processes: Option<&Value>) -> Snapshot {
    let alive = detail
        .and_then(|d| d.get("process"))
        .and_then(|p| p.get("pid"))
        .and_then(Value::as_i64)
        == Some(pid as i64);
    let readable = detail
        .and_then(|d| d.get("readable"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let files = detail
        .and_then(|d| d.get("files"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let sockets = detail
        .and_then(|d| d.get("sockets"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|s| s.get("proto").and_then(Value::as_str) != Some("Unix"))
                .map(|s| {
                    let f = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    (f("proto"), f("local"), f("remote"))
                })
                .collect()
        })
        .unwrap_or_default();
    let children = processes
        .and_then(|p| p.get("processes"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|p| p.get("ppid").and_then(Value::as_i64) == Some(pid as i64))
                .filter_map(|p| {
                    let child = p.get("pid")?.as_i64()? as i32;
                    let name = p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Some((child, name))
                })
                .collect()
        })
        .unwrap_or_default();
    Snapshot {
        alive,
        readable,
        children,
        files,
        sockets,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Connection {
        proto: String,
        local: String,
        remote: String,
    },
    ConnectionClosed {
        proto: String,
        remote: String,
    },
    Listening {
        proto: String,
        local: String,
    },
    Child {
        pid: i32,
        name: String,
    },
    ChildGone {
        pid: i32,
        name: String,
    },
    File(String),
    StartupItem {
        name: String,
        program: String,
    },
    Gone,
}

impl Event {
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Connection { .. } => "connection",
            Event::ConnectionClosed { .. } => "connection_closed",
            Event::Listening { .. } => "listening",
            Event::Child { .. } => "child",
            Event::ChildGone { .. } => "child_gone",
            Event::File(_) => "file",
            Event::StartupItem { .. } => "startup_item",
            Event::Gone => "gone",
        }
    }

    /// One line for a person.
    pub fn text(&self) -> String {
        match self {
            Event::Connection {
                proto,
                local,
                remote,
            } => {
                format!("new connection {proto} {local} → {remote}")
            }
            Event::ConnectionClosed { proto, remote } => format!("closed {proto} → {remote}"),
            Event::Listening { proto, local } => format!("now listening {proto} {local}"),
            Event::Child { pid, name } => format!("started {name} (pid {pid})"),
            Event::ChildGone { pid, name } => format!("{name} (pid {pid}) ended"),
            Event::File(f) => format!("opened {f}"),
            Event::StartupItem { name, program } => {
                format!("a startup item appeared: {name} ({program})")
            }
            Event::Gone => "the process ended".into(),
        }
    }

    pub fn json(&self, at: i64, pid: i32) -> Value {
        let mut v = serde_json::json!({"at": at, "pid": pid, "event": self.kind()});
        let extra = match self {
            Event::Connection {
                proto,
                local,
                remote,
            } => {
                serde_json::json!({"proto": proto, "local": local, "remote": remote})
            }
            Event::ConnectionClosed { proto, remote } => {
                serde_json::json!({"proto": proto, "remote": remote})
            }
            Event::Listening { proto, local } => {
                serde_json::json!({"proto": proto, "local": local})
            }
            Event::Child { pid, name } | Event::ChildGone { pid, name } => {
                serde_json::json!({"child": pid, "name": name})
            }
            Event::File(f) => serde_json::json!({"file": f}),
            Event::StartupItem { name, program } => {
                serde_json::json!({"name": name, "program": program})
            }
            Event::Gone => serde_json::json!({}),
        };
        if let (Some(v), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            v.extend(extra.clone());
        }
        v
    }
}

/// What is new from one look to the next. Files that close are not news: processes open and close
/// files all the time; that they opened one is.
pub fn diff(before: &Snapshot, now: &Snapshot) -> Vec<Event> {
    if before.alive && !now.alive {
        return vec![Event::Gone];
    }
    let mut out = Vec::new();
    for (proto, local, remote) in now.sockets.difference(&before.sockets) {
        if remote.is_empty() || remote.starts_with("*:") {
            out.push(Event::Listening {
                proto: proto.clone(),
                local: local.clone(),
            });
        } else {
            out.push(Event::Connection {
                proto: proto.clone(),
                local: local.clone(),
                remote: remote.clone(),
            });
        }
    }
    for (proto, _, remote) in before.sockets.difference(&now.sockets) {
        if !remote.is_empty() && !remote.starts_with("*:") {
            out.push(Event::ConnectionClosed {
                proto: proto.clone(),
                remote: remote.clone(),
            });
        }
    }
    for (pid, name) in &now.children {
        if !before.children.contains_key(pid) {
            out.push(Event::Child {
                pid: *pid,
                name: name.clone(),
            });
        }
    }
    for (pid, name) in &before.children {
        if !now.children.contains_key(pid) {
            out.push(Event::ChildGone {
                pid: *pid,
                name: name.clone(),
            });
        }
    }
    for f in now.files.difference(&before.files) {
        out.push(Event::File(f.clone()));
    }
    out
}

/// Startup items in `now` that were not in `before`, from `ignition-cli --json`.
pub fn new_startup_items(before: Option<&Value>, now: Option<&Value>) -> Vec<Event> {
    let ids = |v: Option<&Value>| -> BTreeSet<String> {
        v.and_then(|v| v.get("items"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|i| i.get("id").and_then(Value::as_str).map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (Some(_), Some(now_v)) = (before, now) else {
        return Vec::new();
    };
    let old = ids(before);
    now_v
        .get("items")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|i| {
                    i.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| !old.contains(id))
                })
                .map(|i| Event::StartupItem {
                    name: i.get("name").and_then(Value::as_str).unwrap_or("").into(),
                    program: i
                        .get("program")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .into(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The opening line: what the process holds when following starts.
pub fn summary(name: &str, pid: i32, s: &Snapshot) -> String {
    if !s.alive {
        return format!("No process {pid}.");
    }
    if !s.readable {
        return format!(
            "Following {name} (pid {pid}): another user's process, so only its children can be seen; run as root to see its files and sockets."
        );
    }
    format!(
        "Following {name} (pid {pid}): {} open files, {} sockets, {} children. New activity shows below; Ctrl-C stops.",
        s.files.len(),
        s.sockets.len(),
        s.children.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn detail(files: &[&str], sockets: &[(&str, &str, &str)]) -> Value {
        json!({
            "process": {"pid": 42, "name": "agent"},
            "readable": true,
            "files": files,
            "sockets": sockets.iter().map(|(p, l, r)| json!({"proto": p, "local": l, "remote": r, "state": ""})).collect::<Vec<_>>()
        })
    }

    fn procs(children: &[(i32, &str)]) -> Value {
        let mut list: Vec<Value> = children
            .iter()
            .map(|(pid, name)| json!({"pid": pid, "ppid": 42, "name": name}))
            .collect();
        list.push(json!({"pid": 7, "ppid": 1, "name": "unrelated"}));
        json!({"processes": list})
    }

    #[test]
    fn reads_a_snapshot() {
        let d = detail(
            &["/tmp/a"],
            &[
                ("TCP", "192.0.2.5:50000", "203.0.113.9:443"),
                ("Unix", "", ""),
            ],
        );
        let s = snapshot(42, Some(&d), Some(&procs(&[(43, "sh")])));
        assert!(s.alive && s.readable);
        assert_eq!(s.files.len(), 1);
        assert_eq!(s.sockets.len(), 1, "Unix sockets are left out");
        assert_eq!(s.children.get(&43).map(String::as_str), Some("sh"));
        assert!(!snapshot(42, None, None).alive);
    }

    #[test]
    fn says_what_is_new() {
        let a = snapshot(
            42,
            Some(&detail(
                &["/tmp/a"],
                &[("TCP", "192.0.2.5:1", "203.0.113.9:443")],
            )),
            Some(&procs(&[(43, "sh")])),
        );
        let b = snapshot(
            42,
            Some(&detail(
                &["/tmp/a", "/Users/me/.ssh/id_ed25519"],
                &[
                    ("TCP", "192.0.2.5:2", "198.51.100.7:22"),
                    ("TCP", "*:4444", ""),
                ],
            )),
            Some(&procs(&[(44, "curl")])),
        );
        let events = diff(&a, &b);
        let kinds: Vec<&str> = events.iter().map(Event::kind).collect();
        assert!(kinds.contains(&"connection"), "{kinds:?}");
        assert!(kinds.contains(&"listening"));
        assert!(kinds.contains(&"connection_closed"));
        assert!(kinds.contains(&"child") && kinds.contains(&"child_gone"));
        assert!(events.contains(&Event::File("/Users/me/.ssh/id_ed25519".into())));
        assert!(diff(&a, &a).is_empty());
        let gone = snapshot(42, None, None);
        assert_eq!(diff(&a, &gone), [Event::Gone]);
    }

    #[test]
    fn startup_items_that_appear() {
        let before = json!({"items": [{"id": "a", "name": "A", "program": "/a"}]});
        let now = json!({"items": [{"id": "a", "name": "A", "program": "/a"}, {"id": "b", "name": "B", "program": "/Users/me/.x/b"}]});
        assert_eq!(
            new_startup_items(Some(&before), Some(&now)),
            [Event::StartupItem {
                name: "B".into(),
                program: "/Users/me/.x/b".into()
            }]
        );
        assert!(new_startup_items(None, Some(&now)).is_empty());
    }

    #[test]
    fn events_as_text_and_json() {
        let e = Event::Connection {
            proto: "TCP".into(),
            local: "192.0.2.5:1".into(),
            remote: "203.0.113.9:443".into(),
        };
        assert_eq!(e.text(), "new connection TCP 192.0.2.5:1 → 203.0.113.9:443");
        let j = e.json(1000, 42);
        assert_eq!(j["event"], "connection");
        assert_eq!(j["remote"], "203.0.113.9:443");
        assert_eq!(j["at"], 1000);
        let s = Snapshot {
            alive: true,
            readable: false,
            ..Snapshot::default()
        };
        assert!(summary("x", 1, &s).contains("another user's process"));
        assert_eq!(summary("x", 1, &Snapshot::default()), "No process 1.");
    }
}
