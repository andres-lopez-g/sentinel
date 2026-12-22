//! Native Rune desktop analyst console for the Sentinel loopback API.
//!
//! The binary lives in `src/main.rs`; modules are public so integration tests
//! can drive the HTTP client, data contracts and state transitions directly.

pub mod cli;
pub mod client;
pub mod demo;
pub mod gfx;
pub mod model;
pub mod state;
pub mod theme;
pub mod view;
