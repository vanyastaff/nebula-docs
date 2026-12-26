//! `nebula-component`: the contract. `Form` comes from `nebula-schema`, one layer below. Plugins see both only through `nb-sdk`,
//! which leaves out everything marked "engine only".
mod args; mod line; mod lock; mod reply; mod upgrade;
#[cfg(feature = "testing")] mod bench;
#[cfg(feature = "testing")] pub use bench::*;
pub use {args::*, line::*, lock::*, nb_schema::*, reply::*, upgrade::*};
use std::{future::Future, pin::Pin};
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// **What an author says** for people. It holds neither the key nor the inputs nor the kind: those are read from the type, so nothing is written twice.
#[derive(Debug, Clone, Copy)]
pub struct Metadata { pub name: &'static str, pub doc: &'static str, pub version: u32, pub upgrades: fn() -> Upgrades, /** said by a credential: where the secret may go if its owner says nothing else */ pub hosts: &'static [&'static str],
    /// Keys this component had before. Every record that names one of them still means it.
    pub was: &'static [&'static str] }
impl Metadata {
    pub const fn new(name: &'static str, doc: &'static str) -> Metadata { Metadata { name, doc, version: 1, upgrades: Upgrades::none, hosts: &[], was: &[] } }
    pub const fn version(self, version: u32, upgrades: fn() -> Upgrades) -> Metadata { Metadata { version, upgrades, ..self } }
    pub const fn hosts(self, hosts: &'static [&'static str]) -> Metadata { Metadata { hosts, ..self } }
    pub const fn was(self, was: &'static [&'static str]) -> Metadata { Metadata { was, ..self } }
}
/// Everything a component is given: its form, its needs, its rights. `#[derive(Inputs)]` on a struct; the function macros write the struct too.
pub trait Inputs: Sized + Send + 'static { const INPUTS: &'static [Named]; fn take(from: &mut Args) -> Result<Self>; }
/// **Identity.** One impl for every thing in the catalog, whatever its kind, by hand or by a macro. Above it stands one trait for each kind: `Action`, `Connection`, `Credential`.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a component", note = "derive `Inputs` for it and write `impl Component` with its `KEY`, or let `#[verb]`, `#[connection]` or `#[credential]` do it")]
pub trait Component: Inputs { const KEY: &'static str; const METADATA: Metadata; }
/// **What the runtime admits**: the metadata of the author under its key, with what the types say. Nobody writes one by hand.
#[derive(Clone, Copy)] pub struct Definition { pub key: &'static str, pub metadata: Metadata, pub inputs: &'static [Named], pub gives: &'static Shape, pub kind: Kind }
impl Definition {
    /// What the catalog says before a run about everything that is no plain read. A class is the word of an author, and the line names him.
    pub fn effects(&self) -> Vec<String> { self.inputs.iter().filter_map(|a| { let by = a.brings.map_or(String::new(), |b| format!(", as {} says", b.key)); Some(match a.spec {
        Spec::Step(c) => format!("{}: one {c:?}{by}", a.name), Spec::Steps(c) => format!("{}: many {c:?}{by}", a.name), Spec::Hold(_) => format!("{}: keeps something open while it runs", a.name), Spec::Look => format!("{}: reads{by}", a.name), Spec::Act { .. } | Spec::Tools => format!("{}: whatever the calls in it do", a.name), _ => return None }) }).collect() }
}
/// All that a plugin crate offers, and the names it has published.
#[derive(Clone, Copy)] pub struct Plugin { pub key: &'static str, pub lock: &'static str, pub verbs: &'static [&'static [Entry]], pub things: &'static [Thing] }
