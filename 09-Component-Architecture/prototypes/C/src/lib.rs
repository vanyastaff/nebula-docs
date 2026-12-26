//! Entrant C: named stops with rehearsal. Std only.
//! Stubbed: the outside world (`engine::World`), storage (rows in memory, every stop and request goes through JSON text),
//! secrets, schema/validation. `data!`, `form!` and `stops!` are real `macro_rules!`, so everything they emit is compiled.
#![allow(clippy::type_complexity)]
#[macro_use]
pub mod data;
pub mod json;
#[macro_use]
pub mod contract;
pub mod adapters;
pub mod engine;
pub mod nodes;
pub mod rehearse;
#[cfg(test)]
mod tests;
