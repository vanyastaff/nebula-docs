//! `nebula-schema`: plain data with a shape. It knows nothing of connections, steps or calls, and it is a crate of its own here,
//! so the coherence of `Arg` in the next crate is proved and not hidden.
mod form; mod hash; mod json;
pub use {form::*, hash::*, json::{Json, Quiet, Unseal}};
use std::fmt;
pub type Result<T, E = Fault> = std::result::Result<T, E>;

/// `Unknown`, `Held` and `Over` never become data for a model or a list of failed items: the engine stops there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why { Wrong, Refused, /** what was named does not exist any more (404, 410): a cursor that has expired, a job that has ended */ Gone, /** an answer arrived and does not fit the type of the author */ Unread, Later, Unknown, /** this build cannot go on with what an older one left */ Held, /** cancelled */ Over, Crash }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault { pub why: Why, pub text: String }
impl Fault {
    pub fn new(why: Why, text: impl Into<String>) -> Fault { Fault { why, text: text.into() } }
    pub fn wrong(text: impl Into<String>) -> Fault { Fault::new(Why::Wrong, text) }
}
impl fmt::Display for Fault { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:?}: {}", self.why, self.text) } }
