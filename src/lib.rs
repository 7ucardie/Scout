//! Scout: what stands out on a Mac, across the other apps of the Patina suite, and Follow for a
//! process you do not trust. A library that reads the apps' JSON answers through a `Source`, so the
//! Patina suite can hand them over from the apps it links and `scout-cli` can ask their command lines.
//! It only reads. `App` is its window, on its own (`run`) or as a section of Patina (`App::embedded`).

pub mod cli;
pub mod findings;
pub mod follow;
mod gui;
pub mod menu;
pub mod source;
/// The rest of the Patina suite, as the window on its own shows it; the same file in every app.
pub mod suite;

pub use gui::{App, Link, run};
pub use menu::{Menu, MenuItem};
