//! Services: one module per concern. Lane files are filled by later phases.
//!
//! lane A: `read`, `logs`. lane B: `diagnose`, `trace`, `diff`. lane C: `watch`,
//! `write`, `danger`, `blast`. Foundation: `whoami`.

pub mod blast;
pub mod danger;
pub mod diagnose;
pub mod diff;
pub mod logs;
pub mod read;
pub mod trace;
pub mod watch;
pub mod whoami;
pub mod write;
