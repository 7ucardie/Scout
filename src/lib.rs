//! Scout: what stands out on a Mac, across the other apps of the Patina suite, and Follow for a
//! process you do not trust. A library that reads the apps' JSON answers through a `Source`, so the
//! Patina suite can hand them over from the apps it links and `scout-cli` can ask their command lines.
//! It only reads.

pub mod cli;
pub mod findings;
pub mod follow;
pub mod source;
