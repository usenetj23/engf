#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::arithmetic_side_effects))]

pub mod alerts;
pub mod analysis;
pub mod blocked;
pub mod devices;
pub mod dns;
pub mod detect;
pub mod ffi;
pub mod flows;
pub mod forest;
pub mod globe;
pub mod graph;
pub mod ledger;
pub mod log;
pub mod mmdb;
pub mod names;
pub mod order;
pub mod oui;
mod oui_makers;
pub mod patterns;
pub mod pcap;
pub mod programs;
pub mod protocols;
pub mod registered;
pub mod rows;
pub mod rules;
pub mod signatures;
pub mod sankey;
pub mod search;
pub mod selection;
pub mod stats;
pub mod suffixes;
pub mod tls;
pub mod totals;
pub mod wire;
pub mod words;
