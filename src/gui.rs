//! Scout's window, on its own or as a section of Patina: the findings, the inspector of the selected
//! one, and Follow. Every question to the other apps runs on a thread of its own, so the window never
//! waits; and nothing here acts on what it shows: a link hands the finding to the app that can.

use crate::findings::{self, Facts, Finding, Rule, level_word};
use crate::follow::{self, Event};
use crate::menu::{Menu, MenuItem};
use crate::source::Source;
use eframe::egui;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

const LOOK_KEY: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::R);

/// A request for another app of the suite. Embedded, Patina answers it; on its own, Scout has no
/// sibling to open, and shows the link as text to copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    /// One process (Redline).
    Process(i32),
    /// A search in Ignition, for a startup item.
    Startup(String),
    /// A search in Relay, for a process's connections.
    Network(String),
    /// Contain, the one app of the suite that acts, filled in with a process; it asks in its own
    /// dialog before anything happens.
    ContainProcess(i32),
    /// Contain, filled in with a file to quarantine.
    ContainFile(PathBuf),
    /// Contain, filled in with a remote address to block.
    ContainAddress(String),
}

enum Msg {
    Found {
        found: Vec<Finding>,
        missing: Vec<String>,
    },
    Following(String),
    Events(Vec<(i64, Event)>),
}

/// One thing the user can do with a finding: the inspector's buttons and the Finding menu are
/// built from the same list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Follow(i32, String),
    Link(Link),
    /// Every target of the finding at once, for Contain.
    Contain(Vec<Link>),
    CopyPath(String),
}

impl Action {
    /// Contain with nothing to fill in is shown, but greyed out.
    pub fn enabled(&self) -> bool {
        !matches!(self, Action::Contain(links) if links.is_empty())
    }
}

/// What Contain is handed for a finding: its process, the file it is about, and the remote
/// addresses its process talks to. Plain, so it is tested.
pub fn contain_links(f: &Finding) -> Vec<Link> {
    let mut out = Vec::new();
    if let Some(pid) = f.pid {
        out.push(Link::ContainProcess(pid));
    }
    // A program that is gone leaves nothing to quarantine; a runtime's shell is the system's own.
    if let Some(path) = f.path.as_deref().filter(|p| !p.is_empty())
        && !matches!(f.rule, Rule::MissingProgram | Rule::RuntimeShell)
    {
        out.push(Link::ContainFile(PathBuf::from(path)));
    }
    for addr in &f.remotes {
        // Blocking this Mac's own or no address would only break things here.
        let ip = addr.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        if ip.is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified()) {
            out.push(Link::ContainAddress(addr.clone()));
        }
    }
    out
}

/// The name its process goes by in Relay and Follow: a startup item is named by its label, but
/// what runs is its program.
fn process_name(f: &Finding) -> String {
    f.path
        .as_deref()
        .filter(|_| f.app == "Ignition")
        .and_then(|p| std::path::Path::new(p).file_name())
        .map_or(f.subject.clone(), |n| n.to_string_lossy().into_owned())
}

/// The actions a finding offers, in the order shown. Plain, so it is tested. Contain only exists
/// in Patina: on its own Scout has no way to hand it a target.
pub fn actions_for(f: &Finding, embedded: bool) -> Vec<(String, Action)> {
    let mut out = Vec::new();
    if let Some(pid) = f.pid {
        out.push(("Follow".to_string(), Action::Follow(pid, process_name(f))));
        out.push((
            "Inspect in Redline".to_string(),
            Action::Link(Link::Process(pid)),
        ));
    }
    if f.app == "Ignition" {
        out.push((
            "Show in Ignition".to_string(),
            Action::Link(Link::Startup(f.subject.clone())),
        ));
    }
    if f.app == "Relay" || f.pid.is_some() {
        out.push((
            "Show in Relay".to_string(),
            Action::Link(Link::Network(process_name(f))),
        ));
    }
    if let Some(path) = &f.path {
        out.push(("Copy Path".to_string(), Action::CopyPath(path.clone())));
    }
    if embedded {
        out.push(("Contain…".to_string(), Action::Contain(contain_links(f))));
    }
    out
}

/// The findings the table shows: filtered by the search and the Only Unusual switch.
pub fn visible<'a>(found: &'a [Finding], query: &str, only_unusual: bool) -> Vec<&'a Finding> {
    let q = query.trim().to_lowercase();
    found
        .iter()
        .filter(|f| !only_unusual || f.weight >= 2)
        .filter(|f| {
            q.is_empty()
                || f.subject.to_lowercase().contains(&q)
                || f.why.to_lowercase().contains(&q)
                || f.path.as_deref().unwrap_or("").to_lowercase().contains(&q)
        })
        .collect()
}

struct Following {
    pid: i32,
    name: String,
    summary: String,
    events: Vec<(i64, Event)>,
    stop: Arc<AtomicBool>,
}

pub struct App {
    source: Arc<dyn Source + Send + Sync>,
    embedded: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    found: Vec<Finding>,
    missing: Vec<String>,
    looking: bool,
    looked_at: Option<Instant>,
    selected: Option<usize>,
    query: String,
    only_unusual: bool,
    following: Option<Following>,
    links: Vec<Link>,
    /// On its own, the last link asked for: there is no sibling app to open.
    note: Option<String>,
    wake: egui::Context,
}

impl App {
    /// For use inside another window (the Patina suite), with the source it hands over: links go to
    /// the host through `take_links`.
    pub fn embedded(ctx: &egui::Context, source: Arc<dyn Source + Send + Sync>) -> Self {
        Self::new(ctx, source, true)
    }

    pub fn new(ctx: &egui::Context, source: Arc<dyn Source + Send + Sync>, embedded: bool) -> Self {
        let (tx, rx) = channel();
        App {
            source,
            embedded,
            tx,
            rx,
            found: Vec::new(),
            missing: Vec::new(),
            looking: false,
            looked_at: None,
            selected: None,
            query: String::new(),
            only_unusual: false,
            following: None,
            links: Vec::new(),
            note: None,
            wake: ctx.clone(),
        }
    }

    /// The requests for other apps raised since the last call.
    pub fn take_links(&mut self) -> Vec<Link> {
        std::mem::take(&mut self.links)
    }

    /// Search the findings for this text.
    pub fn show_search(&mut self, text: &str) {
        self.query = text.to_string();
    }

    /// Ask the apps again, on a thread of its own.
    pub fn look(&mut self) {
        if self.looking {
            return;
        }
        self.looking = true;
        let (source, tx, wake) = (self.source.clone(), self.tx.clone(), self.wake.clone());
        std::thread::spawn(move || {
            let mut missing = Vec::new();
            let mut ask =
                |r: Result<serde_json::Value, String>| r.map_err(|e| missing.push(e)).ok();
            let facts = Facts {
                startup: ask(source.startup()),
                processes: ask(source.processes()),
                connections: ask(source.connections()),
                home: std::env::var("HOME").ok(),
            };
            let me = std::process::id() as i32;
            let mut found = findings::find(&facts);
            found.retain(|f| f.pid != Some(me));
            let _ = tx.send(Msg::Found { found, missing });
            wake.request_repaint();
        });
    }

    /// Start following a process: a thread looks every two seconds and sends what is new.
    pub fn follow(&mut self, pid: i32, name: &str) {
        self.stop_following();
        let stop = Arc::new(AtomicBool::new(false));
        self.following = Some(Following {
            pid,
            name: name.to_string(),
            summary: "Looking…".into(),
            events: Vec::new(),
            stop: stop.clone(),
        });
        let (source, tx, wake) = (self.source.clone(), self.tx.clone(), self.wake.clone());
        let name = name.to_string();
        std::thread::spawn(move || {
            let look = || {
                follow::snapshot(
                    pid,
                    source.process(pid).ok().as_ref(),
                    source.processes().ok().as_ref(),
                )
            };
            let mut last = look();
            let _ = tx.send(Msg::Following(follow::summary(&name, pid, &last)));
            wake.request_repaint();
            if !last.alive {
                return;
            }
            let mut startup = source.startup().ok();
            let mut startup_at = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(2));
                if stop.load(Ordering::Relaxed) {
                    return;
                }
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
                let gone = events.contains(&Event::Gone);
                if !events.is_empty() {
                    let at = unix_now();
                    let _ = tx.send(Msg::Events(events.into_iter().map(|e| (at, e)).collect()));
                    wake.request_repaint();
                }
                if gone {
                    return;
                }
                last = now;
            }
        });
    }

    pub fn stop_following(&mut self) {
        if let Some(f) = self.following.take() {
            f.stop.store(true, Ordering::Relaxed);
        }
    }

    fn poll(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Found { found, missing } => {
                    self.found = found;
                    self.missing = missing;
                    self.looking = false;
                    self.looked_at = Some(Instant::now());
                    self.selected = None;
                }
                Msg::Following(summary) => {
                    if let Some(f) = &mut self.following {
                        f.summary = summary;
                    }
                }
                Msg::Events(events) => {
                    if let Some(f) = &mut self.following {
                        f.events.extend(events);
                    }
                }
            }
        }
    }

    /// Background work for every frame: the first look happens when the section is first shown.
    /// Follow keeps watching while another section is on screen: the user asked for it.
    pub fn logic(&mut self, ctx: &egui::Context, active: bool) {
        self.poll();
        if active {
            if self.looked_at.is_none() && !self.looking {
                self.look();
            }
            if ctx.input_mut(|i| i.consume_shortcut(&LOOK_KEY)) {
                self.look();
            }
        }
    }

    fn selected(&self) -> Option<&Finding> {
        let shown = visible(&self.found, &self.query, self.only_unusual);
        self.selected.and_then(|i| shown.get(i).copied())
    }

    /// The menus for the state the app is in now; Patina shows them while Scout is on screen.
    pub fn menus(&self) -> Vec<Menu> {
        let item = MenuItem::action;
        let mut finding = Vec::new();
        match self.selected() {
            Some(f) => {
                for (i, (label, action)) in actions_for(f, self.embedded).into_iter().enumerate() {
                    finding.push(item(&format!("finding.{i}"), &label).enabled(action.enabled()));
                }
            }
            None => finding.push(item("finding.none", "Select a Finding").enabled(false)),
        }
        finding.push(MenuItem::Separator);
        finding.push(item("follow.stop", "Stop Following").enabled(self.following.is_some()));
        vec![
            Menu {
                title: "File".into(),
                items: vec![
                    item("file.look", "Look Again")
                        .shortcut(LOOK_KEY)
                        .enabled(!self.looking),
                ],
            },
            Menu {
                title: "View".into(),
                items: vec![item("view.unusual", "Only Unusual").checked(self.only_unusual)],
            },
            Menu {
                title: "Finding".into(),
                items: finding,
            },
        ]
    }

    pub fn menu_action(&mut self, ctx: &egui::Context, id: &str) {
        match id {
            "file.look" => self.look(),
            "view.unusual" => {
                self.only_unusual = !self.only_unusual;
                self.selected = None;
            }
            "follow.stop" => self.stop_following(),
            _ => {
                if let Some(i) = id
                    .strip_prefix("finding.")
                    .and_then(|i| i.parse::<usize>().ok())
                    && let Some(action) = self
                        .selected()
                        .and_then(|f| actions_for(f, self.embedded).into_iter().nth(i))
                        .map(|(_, a)| a)
                        .filter(Action::enabled)
                {
                    self.apply(ctx, action);
                }
            }
        }
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Follow(pid, name) => self.follow(pid, &name),
            Action::CopyPath(path) => ctx.copy_text(path),
            Action::Link(link) => self.raise(link),
            Action::Contain(links) => links.into_iter().for_each(|l| self.raise(l)),
        }
    }

    fn raise(&mut self, link: Link) {
        if self.embedded {
            self.links.push(link);
        } else {
            self.note = Some(match link {
                Link::Process(pid) => format!("In Redline: redline {pid}"),
                Link::Startup(name) => format!("In Ignition: ignition \"{name}\""),
                Link::Network(name) => format!("In Relay: search for \"{name}\""),
                Link::ContainProcess(pid) => format!("In Contain: process {pid}"),
                Link::ContainFile(path) => format!("In Contain: {}", path.display()),
                Link::ContainAddress(addr) => format!("In Contain: {addr}"),
            });
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut todo: Option<Action> = None;
        self.top_bar(ui);
        self.status_bar(ui);
        if self.following.is_some() {
            self.follow_panel(ui);
        }
        self.inspector(ui, &mut todo);
        egui::CentralPanel::default().show(ui, |ui| self.table(ui));
        if let Some(a) = todo {
            self.apply(&ctx, a);
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("scout-top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .hint_text("Search findings")
                        .desired_width(240.0),
                );
                if ui
                    .checkbox(&mut self.only_unusual, "Only unusual")
                    .changed()
                {
                    self.selected = None;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.looking, egui::Button::new("Look Again"))
                        .on_hover_text("Ask Ignition, Redline and Relay again (⌘R)")
                        .clicked()
                    {
                        self.look();
                    }
                    if self.looking {
                        ui.spinner();
                    }
                });
            });
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("scout-status").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let shown = visible(&self.found, &self.query, self.only_unusual).len();
                match self.looked_at {
                    None => {
                        ui.weak("Asking the apps…");
                    }
                    Some(t) => {
                        ui.weak(format!(
                            "{shown} of {} findings · looked {} ago · a tool to look with, not an antivirus",
                            self.found.len(),
                            ago(t.elapsed())
                        ));
                    }
                }
                if !self.missing.is_empty() {
                    ui.label(
                        egui::RichText::new(format!(
                            "Not the whole picture: {}",
                            self.missing.join("; ")
                        ))
                        .color(ui.visuals().warn_fg_color),
                    );
                }
                if let Some(note) = &self.note {
                    ui.weak(note);
                }
            });
        });
    }

    fn follow_panel(&mut self, ui: &mut egui::Ui) {
        let mut stop = false;
        egui::Panel::bottom("scout-follow")
            .resizable(true)
            .default_size(180.0)
            .show(ui, |ui| {
                let Some(f) = &self.following else {
                    return;
                };
                ui.horizontal(|ui| {
                    ui.strong(format!("Following {} (pid {})", f.name, f.pid));
                    if ui.button("Stop").clicked() {
                        stop = true;
                    }
                });
                ui.weak(&f.summary);
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if f.events.is_empty() {
                            ui.weak("Nothing new yet.");
                        }
                        for (at, e) in &f.events {
                            ui.horizontal(|ui| {
                                ui.monospace(clock(*at));
                                ui.label(e.text());
                            });
                        }
                    });
            });
        if stop {
            self.stop_following();
        }
    }

    fn inspector(&mut self, ui: &mut egui::Ui, todo: &mut Option<Action>) {
        let Some(f) = self.selected().cloned() else {
            return;
        };
        egui::Panel::right("scout-inspector")
            .resizable(true)
            .min_size(260.0)
            .default_size(320.0)
            .show(ui, |ui| {
                ui.heading(&f.subject);
                ui.label(level(ui, f.weight));
                ui.add_space(4.0);
                ui.label(&f.why);
                ui.add_space(6.0);
                egui::Grid::new("scout-facts")
                    .num_columns(2)
                    .show(ui, |ui| {
                        if let Some(pid) = f.pid {
                            ui.weak("Process");
                            ui.label(pid.to_string());
                            ui.end_row();
                        }
                        if let Some(path) = &f.path {
                            ui.weak("Path");
                            ui.add(egui::Label::new(path).wrap());
                            ui.end_row();
                        }
                        ui.weak("Shown in");
                        ui.label(f.app);
                        ui.end_row();
                    });
                ui.add_space(8.0);
                for (label, action) in actions_for(&f, self.embedded) {
                    if ui
                        .add_enabled(action.enabled(), egui::Button::new(label))
                        .clicked()
                    {
                        *todo = Some(action);
                    }
                }
            });
    }

    fn table(&mut self, ui: &mut egui::Ui) {
        let shown: Vec<Finding> = visible(&self.found, &self.query, self.only_unusual)
            .into_iter()
            .cloned()
            .collect();
        if shown.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.weak(if self.looked_at.is_none() {
                    "Asking Ignition, Redline and Relay…"
                } else {
                    "Nothing stands out."
                });
            });
            return;
        }
        use egui_extras::{Column, TableBuilder};
        // A click anywhere on a row selects it; selectable text would take the click instead.
        ui.style_mut().interaction.selectable_labels = false;
        let mut clicked = None;
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(170.0).clip(true))
            .column(Column::remainder().clip(true))
            .column(Column::auto().at_least(70.0))
            .header(22.0, |mut h| {
                for title in ["Level", "What", "Why", "See in"] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, shown.len(), |mut row| {
                    let i = row.index();
                    let f = &shown[i];
                    let selected = self.selected == Some(i);
                    row.set_selected(selected);
                    row.col(|ui| {
                        let text = level(ui, f.weight);
                        // Red on the blue of a selected row cannot be read.
                        ui.label(if selected {
                            text.color(ui.visuals().text_color())
                        } else {
                            text
                        });
                    });
                    row.col(|ui| {
                        ui.label(match f.pid {
                            Some(pid) => format!("{} ({pid})", f.subject),
                            None => f.subject.clone(),
                        });
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&f.why).truncate());
                    });
                    row.col(|ui| {
                        ui.weak(f.app);
                    });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        if let Some(i) = clicked {
            self.selected = if self.selected == Some(i) {
                None
            } else {
                Some(i)
            };
        }
    }
}

fn level(ui: &egui::Ui, weight: u8) -> egui::RichText {
    let color = match weight {
        3.. => ui.visuals().error_fg_color,
        2 => ui.visuals().warn_fg_color,
        _ => ui.visuals().weak_text_color(),
    };
    egui::RichText::new(format!("● {}", level_word(weight))).color(color)
}

fn ago(d: Duration) -> String {
    match d.as_secs() {
        0..60 => format!("{} s", d.as_secs()),
        60..3600 => format!("{} min", d.as_secs() / 60),
        s => format!("{} h", s / 3600),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// "14:03:22", in UTC like the command line's JSON times.
fn clock(secs: i64) -> String {
    let s = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

/// Scout on its own, asking the apps' command lines.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Scout")
            .with_inner_size([1200.0, 760.0])
            .with_min_inner_size([760.0, 420.0])
            .with_app_id("scout")
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/scout.png"))
                    .expect("bundled icon is a valid png"),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "Scout",
        opts,
        Box::new(|cc| {
            let app = App::new(&cc.egui_ctx, Arc::new(crate::source::Commands), false);
            Ok(Box::new(Window(app, Suite::default())))
        }),
    )?;
    Ok(())
}

/// The app as the only thing in its own window, with the way to the rest of the suite.
struct Window(App, Suite);

/// Whether the suite window is open, and the bundles found when it opened.
#[derive(Default)]
struct Suite {
    open: bool,
    found: Option<Vec<Option<std::path::PathBuf>>>,
}

impl eframe::App for Window {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.0.logic(ctx, true);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        crate::suite::strip(ui, &mut self.1.open);
        self.0.ui(ui);
        let ctx = ui.ctx().clone();
        crate::suite::window(&ctx, &mut self.1.open, "Scout", &mut self.1.found);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu::{MenuItem, ids};

    fn finding(app: &'static str, pid: Option<i32>, weight: u8) -> Finding {
        Finding {
            rule: Rule::OddPlace,
            weight,
            subject: "agent".into(),
            pid,
            path: Some("/Users/me/.updater/agent".into()),
            why: "Runs from a hidden folder (.updater)".into(),
            app,
            remotes: Vec::new(),
        }
    }

    fn labels(f: &Finding, embedded: bool) -> Vec<String> {
        actions_for(f, embedded)
            .into_iter()
            .map(|(l, _)| l)
            .collect()
    }

    #[test]
    fn actions_follow_the_finding() {
        assert_eq!(
            labels(&finding("Redline", Some(42), 2), false),
            ["Follow", "Inspect in Redline", "Show in Relay", "Copy Path"]
        );
        assert_eq!(
            labels(&finding("Ignition", None, 1), false),
            ["Show in Ignition", "Copy Path"]
        );
        assert_eq!(
            actions_for(&finding("Redline", Some(42), 2), false)[1].1,
            Action::Link(Link::Process(42))
        );
        // Nothing here acts on a process: following and links only, Contain's included.
        for f in [
            finding("Relay", Some(7), 3),
            finding("Ignition", Some(8), 2),
        ] {
            for (_, a) in actions_for(&f, true) {
                assert!(matches!(
                    a,
                    Action::Follow(..) | Action::Link(_) | Action::Contain(_) | Action::CopyPath(_)
                ));
            }
        }
    }

    #[test]
    fn a_startup_item_is_followed_by_its_program() {
        let mut f = finding("Ignition", Some(8), 3);
        f.subject = "com.update.agent".into();
        let all: Vec<Action> = actions_for(&f, false).into_iter().map(|(_, a)| a).collect();
        assert!(all.contains(&Action::Follow(8, "agent".into())));
        assert!(all.contains(&Action::Link(Link::Network("agent".into()))));
        assert!(all.contains(&Action::Link(Link::Startup("com.update.agent".into()))));
    }

    #[test]
    fn contain_only_in_patina() {
        let f = finding("Redline", Some(42), 2);
        assert_eq!(
            labels(&f, true).last().map(String::as_str),
            Some("Contain…")
        );
        assert!(!labels(&f, false).iter().any(|l| l.starts_with("Contain")));
        assert!(
            !labels(&finding("Ignition", None, 1), false)
                .iter()
                .any(|l| l.starts_with("Contain"))
        );
    }

    #[test]
    fn contain_gets_every_target_of_the_finding() {
        // A process in an odd place: the process and its program.
        assert_eq!(
            contain_links(&finding("Redline", Some(42), 2)),
            [
                Link::ContainProcess(42),
                Link::ContainFile("/Users/me/.updater/agent".into())
            ]
        );
        // An unsigned startup item that is not running: its program.
        let item = Finding {
            rule: Rule::UnsignedStartup,
            subject: "com.update.agent".into(),
            ..finding("Ignition", None, 2)
        };
        assert_eq!(
            contain_links(&item),
            [Link::ContainFile("/Users/me/.updater/agent".into())]
        );
        // A runtime's shell: the process, never the file, which is the system's own shell.
        let shell = Finding {
            rule: Rule::RuntimeShell,
            path: Some("/bin/sh".into()),
            ..finding("Redline", Some(43), 1)
        };
        assert_eq!(contain_links(&shell), [Link::ContainProcess(43)]);
        // A listener that also talks out: the process, its program, and the one remote address
        // that is not this Mac or no address at all.
        let conn = Finding {
            rule: Rule::ListensEverywhere,
            path: Some("/private/tmp/x".into()),
            remotes: [
                "192.0.2.10",
                "127.0.0.1",
                "::1",
                "0.0.0.0",
                "::",
                "::ffff:127.0.0.1",
            ]
            .map(String::from)
            .to_vec(),
            ..finding("Relay", Some(7), 3)
        };
        assert_eq!(
            contain_links(&conn),
            [
                Link::ContainProcess(7),
                Link::ContainFile("/private/tmp/x".into()),
                Link::ContainAddress("192.0.2.10".into())
            ]
        );
    }

    #[test]
    fn contain_is_greyed_out_with_nothing_to_hand_over() {
        let loopback = Finding {
            path: None,
            remotes: vec!["127.0.0.1".into(), "::1".into()],
            ..finding("Relay", None, 1)
        };
        assert!(contain_links(&loopback).is_empty());
        let gone = Finding {
            rule: Rule::MissingProgram,
            ..finding("Ignition", None, 1)
        };
        assert!(contain_links(&gone).is_empty());

        let ctx = egui::Context::default();
        let mut app = App::new(&ctx, Arc::new(crate::source::Commands), true);
        app.found = vec![loopback];
        app.looked_at = Some(Instant::now());
        app.selected = Some(0);
        let m = app.menus();
        let contain = m[2].items.iter().find_map(|i| match i {
            MenuItem::Action {
                id, label, enabled, ..
            } if label == "Contain…" => Some((id.clone(), *enabled)),
            _ => None,
        });
        let (id, enabled) = contain.expect("Contain… in the Finding menu");
        assert!(!enabled);
        app.menu_action(&ctx, &id);
        assert!(app.take_links().is_empty());
    }

    #[test]
    fn contain_raises_every_link_at_once() {
        let ctx = egui::Context::default();
        let mut app = App::new(&ctx, Arc::new(crate::source::Commands), true);
        app.found = vec![Finding {
            remotes: vec!["192.0.2.10".into()],
            ..finding("Redline", Some(42), 2)
        }];
        app.looked_at = Some(Instant::now());
        app.selected = Some(0);
        let last = actions_for(&app.found[0], true).len() - 1;
        app.menu_action(&ctx, &format!("finding.{last}"));
        assert_eq!(
            app.take_links(),
            [
                Link::ContainProcess(42),
                Link::ContainFile("/Users/me/.updater/agent".into()),
                Link::ContainAddress("192.0.2.10".into())
            ]
        );
    }

    #[test]
    fn the_table_filters() {
        let found = vec![finding("Redline", Some(1), 3), finding("Ignition", None, 1)];
        assert_eq!(visible(&found, "", false).len(), 2);
        assert_eq!(visible(&found, "", true).len(), 1);
        assert_eq!(visible(&found, "UPDATER", false).len(), 2);
        assert!(visible(&found, "nothing like it", false).is_empty());
    }

    #[test]
    fn menus_offer_the_selected_findings_actions() {
        let ctx = egui::Context::default();
        let mut app = App::new(&ctx, Arc::new(crate::source::Commands), true);
        let m = app.menus();
        assert_eq!(
            ids(&m),
            ["file.look", "view.unusual", "finding.none", "follow.stop"]
        );
        app.found = vec![finding("Redline", Some(42), 2)];
        app.looked_at = Some(Instant::now());
        app.selected = Some(0);
        let m = app.menus();
        assert!(ids(&m).contains(&"finding.1"));
        app.menu_action(&ctx, "finding.1");
        assert_eq!(app.take_links(), [Link::Process(42)]);
        app.menu_action(&ctx, "view.unusual");
        assert!(app.only_unusual && app.selected.is_none());
    }

    #[test]
    fn on_its_own_a_link_is_shown_not_raised() {
        let ctx = egui::Context::default();
        let mut app = App::new(&ctx, Arc::new(crate::source::Commands), false);
        app.apply(&ctx, Action::Link(Link::Startup("com.x".into())));
        assert!(app.take_links().is_empty());
        assert_eq!(app.note.as_deref(), Some("In Ignition: ignition \"com.x\""));
        assert_eq!(clock(3661), "01:01:01");
        assert_eq!(ago(Duration::from_secs(125)), "2 min");
    }
}
