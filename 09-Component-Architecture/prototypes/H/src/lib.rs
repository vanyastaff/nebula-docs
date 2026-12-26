//! Entrant B, the final: one form, needs at addresses; what rests is a document, requests too; and the catalog names every write. Std only; the derives are in `macros/`.
#![forbid(unsafe_code)]
extern crate self as b; // the derives write `::b::..`
pub mod json;
pub mod form;
pub mod ability;
pub mod store;
pub mod gate;
pub mod kind;
pub mod record;
pub mod upgrade;
pub mod engine;
pub mod old;
pub mod world;
pub mod http;
pub mod nodes;
pub mod lock;
/// What `nebula-sdk` gives to an author of nodes, triggers and connections.
pub mod prelude {
    pub use crate::{Fault, Result, ability::*, form::*, gate::*, http::{Auth, Bearer, Get, Headers, HttpClient, OAuth2, OAuthTokens, Path, Request, SignHttp, SignHttp2, TokenRequest, Wire, part}, json::Json, entries, kind::*, oauth2, offers, upgrade::{On, Step, Upgrade}};
    pub use b_macros::{component, Data, Form, Gated, Ports, Write};
}
pub type Result<T, E = Fault> = std::result::Result<T, E>;

#[derive(Clone, Debug, PartialEq)]
pub enum Fault {
    At(String, Box<Fault>),          // where in the form
    NotData,                         // a need met plain data, or the other way round
    Bad(String),                     // it did not happen, and that is known
    Gone(String),                    // what was asked for is not there (any more): 404, 410, an expired mark
    Unknown(String),                 // an effect whose end nobody knows, or an answer that this build cannot read: another build, or a person
    Revoked(String),                 // the connection was withdrawn
    Closed(String),                  // the run is being ended, or another worker has it: nothing new may begin
    Waits(&'static str, String, String), // not a fault: the body is parked at a question. Only the engine sees it
    Crash,                           // test hook: the process died here
}
impl Fault {
    pub fn bad(t: impl Into<String>) -> Self { Self::Bad(t.into()) }
    /// Only this may become data: an answer to a model, a failed item, a branch. Everything else ends or stops the step.
    pub fn is_answer(&self) -> bool { matches!(self, Self::At(..) | Self::NotData | Self::Bad(_) | Self::Gone(_)) }
}
impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::At(p, e) => write!(f, "{p}: {e}"), Self::NotData => f.write_str("a connection cannot be read from data"), Self::Bad(t) | Self::Gone(t) => f.write_str(t),
            Self::Unknown(t) => write!(f, "unknown end: {t}"), Self::Revoked(t) => write!(f, "{t} was revoked"), Self::Closed(t) => f.write_str(t), Self::Waits(on, shown, _) => write!(f, "waits for {on}: {shown}"), Self::Crash => f.write_str("crash") }
    }
}
/// Enough of an executor for futures that never really wait.
pub fn block_on<T>(f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop { if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) { return v } std::thread::yield_now(); }
}
