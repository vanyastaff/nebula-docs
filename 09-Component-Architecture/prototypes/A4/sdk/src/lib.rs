//! What a plugin sees. Not here, on purpose: `Host`, `CallCx`, `Live`: everything that could make an `On`, a `Step` or an `Args`.
//! (A dependency on `nb-core` is refused by the layer list in `deny.toml`, as today.)
pub use nb_core::{Ability, Act, Action, Again, Among, AnswerAt, Asks, Bring, Brought, Arg, Args, AsNeed, Ask, Back, Blob, BoxFut, Choice, Class, Component, Connection, Credential, Definition, Door, Effect, Ends, Entry, Event, Fault, Feed, Field, Form, Gives, Got, Grant, Heard, Hears, Hold, Hook, Inputs,
    Issued, Job, Json, Kept, Kind, Leased, Letter, Login, Look, Looks, Metadata, Mint, Miss, Named, NoKey, Now, OldAction, OldCx, OldResult, On, Once, Open, Page, Pass, Pick, Plugin, Ports, Progress, Proof, Put, Right, Rule, Question, Reach, Reply, Result, Sealed, Secret, Sessions, Settled, Shape, Since, Sleep, Spec, Step, Steps,
    Target, Thing, Ticket, ToolCard, Tools, Turn, Upgrades, VerbId, Watch, Why, Wire, Wish, Write, ability, connection as offer_connection, credential as offer_credential, base32hex, hex, hmac, id_of, locked_thing, locked_verbs, old as offer_old, plain, sealed, sha256, verb, whole};
#[cfg(feature = "testing")] pub use nb_core::Bench;
pub use nb_macros::{Form, Inputs, Secret, Uses, connection, credential, pieces, verb, verbs};

/// Used by generated code: the `T` of `Result<T>`, the key of a receiver, the secret of a lease.
#[diagnostic::on_unimplemented(message = "a component hands back a `Result<_>`, not `{Self}`")]
pub trait Outcome { type Ok; }
impl<T> Outcome for Result<T> { type Ok = T; }
#[diagnostic::on_unimplemented(message = "verbs belong to a line, `On<Connection>`, not to `{Self}`")]
pub trait Receiver { const KEY: &'static str; }
impl<T: Reach + ?Sized> Receiver for On<T> { const KEY: &'static str = T::KEY; }
/// The one constant of a plugin crate, and the place where rustc compares its names with the published ones. An empty `contract.lock` is a plugin that was never published.
#[macro_export] macro_rules! plugin { (key: $k:literal, lock: $l:literal, verbs: [$($v:expr),* $(,)?], things: [$($t:expr),* $(,)?] $(,)?) => {
    pub const PLUGIN: $crate::Plugin = $crate::Plugin { key: $k, lock: include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", $l)), verbs: &[$($v),*], things: &[$($t),*] };
    const _: () = { $crate::whole(PLUGIN.lock); let at = 0; $(let at = $crate::locked_verbs($k, $v, PLUGIN.lock, at);)* $(let at = $crate::locked_thing(&$t, PLUGIN.lock, at);)* let _ = at; }; };
    // The short way: `actions: [Issues for Github, load], connections: [Github], credentials: [Pat]`.
    (key: $k:literal, lock: $l:literal, actions: [$($($a:ident)::+ $(for $on:ty)?),* $(,)?] $(, connections: [$($c:ty),* $(,)?])? $(, credentials: [$($s:ty),* $(,)?])? $(,)?) => {
        $crate::plugin! { key: $k, lock: $l, verbs: [$($crate::verbs_of!($($a)::+ $(for $on)?)),*], things: [$($($crate::offer_connection::<$c>(),)*)? $($($crate::offer_credential::<$s>(),)*)?] } }; }
#[doc(hidden)] #[macro_export] macro_rules! verbs_of { ($set:path) => { &[$crate::verb::<$set>()] }; ($($set:ident)::+ for $on:ty) => { <$crate::On<$on> as $($set)::+>::VERBS } }

/// Two requests at once: steps have names, so their order does not matter.
pub async fn both<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> (A, B) {
    let (mut a, mut b) = (std::pin::pin!(a), std::pin::pin!(b));
    let (mut x, mut y) = (None, None);
    std::future::poll_fn(move |cx| {
        if x.is_none() && let std::task::Poll::Ready(v) = a.as_mut().poll(cx) { x = Some(v) }
        if y.is_none() && let std::task::Poll::Ready(v) = b.as_mut().poll(cx) { y = Some(v) }
        if x.is_some() && y.is_some() && let (Some(x), Some(y)) = (x.take(), y.take()) { std::task::Poll::Ready((x, y)) } else { std::task::Poll::Pending }
    }).await
}
