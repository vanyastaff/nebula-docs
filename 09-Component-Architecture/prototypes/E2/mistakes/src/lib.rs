//! Author mistakes. `cargo build -p mistakes --features m1` … `m9`; each must fail. Not part of the tests that must pass.
#![allow(unused)]
use plugin_postgres::{Execute, Postgres, Query};
use sdk::*;
form! { pub struct Text { text: String } }
macro_rules! me { ($t:ident: $k:ident, $c:ty, $n:ty) => { pub struct $t; impl Component for $t { type Kind = kind::$k; type Config = $c; type Needs = $n; const KEY: &'static str = "bad.one"; fn metadata() -> Metadata { Metadata::new("", "") } } } }
#[cfg(feature = "m1")] mod m1 { use super::*; me!(Spark: Job, Text, ()); // a remote job nobody can stop
    impl Job for Spark { type Ticket = String; type Output = String;
        async fn submit(f: Text, _: &(), _: &Cx) -> Result<String, Fault> { Ok(f.text) }
        async fn poll(t: &String, _: &(), _: &Cx) -> Result<Progress<String, String>, Fault> { Ok(Progress::Done(t.clone())) } } }
#[cfg(feature = "m2")] mod m2 { use super::*; me!(Issues: Paged, Text, ()); // says one kind, writes another
    impl Call for Issues { type Output = (); async fn run(_: Text, _: &(), _: &Cx) -> Result<(), Fault> { Ok(()) } } }
#[cfg(feature = "m3")] mod m3 { use super::*; form! { pub struct Row { db: On<Postgres>, sql: String } } } // a connection in the form
#[cfg(feature = "m4")] mod m4 { use super::*; me!(Forgot: Call, Text, ()); // the kind's trait is missing
    fn plugin(w: &mut engine::World) -> Result<(), Fault> { w.node::<Forgot>()?; Ok(()) } }
#[cfg(feature = "m5")] mod m5 { use super::*; needs! { pub struct Bad { other: On<Query> } } } // an action as a need
#[cfg(feature = "m6")] mod m6 { use super::*; me!(Token: Credential, Text, ()); pub struct Plain; // gives what it cannot do
    impl Credential for Token { type Live = Plain; type State = Text; async fn obtain(s: &Text, _: &()) -> Result<Text, Fault> { Ok(s.clone()) } fn live(_: &Text) -> Plain { Plain }
        fn gives() -> Gives<Plain> { Gives::none().ability::<dyn HttpAuth>(|live| live) } } }
#[cfg(feature = "m7")] mod m7 { use super::*; needs! { pub struct N { dbs: Many<Postgres> } } fn f(n: &N, p: &Pick<plugin_postgres::Login>) { let _ = n.dbs.at(p); } } // a name of another group
#[cfg(feature = "m8")] mod m8 { use super::*; async fn f(n: &Only<Postgres>) -> Result<(), Fault> { let raw = n.on.reach(&Inside { once: String::new() })?; Ok(()) } } // around the book
#[cfg(feature = "m10")] mod m10 { use super::*; async fn f(n: &Only<Postgres>) { let raw = n.on.peek::<plugin_postgres::Pg>(); } } // the other way around the book
#[cfg(feature = "m11")] mod m11 { use super::*; #[component(Call, name = "x", about = "y", config = Text)] pub struct NoKey; } // no key
#[cfg(feature = "m12")] mod m12 { use super::*; form! { pub struct Pay { cents: i64 } } // a request that changes something and says it looks
    impl Operation<Postgres> for Pay { type Does = does::Read; type Output = Json; const KEY: &'static str = "pay";
        async fn send(&self, _: &plugin_postgres::Pg, cx: &Inside) -> Result<Json, Miss> { net::call(cx, "bank", "pay") } } }
#[cfg(feature = "m13")] mod m13 { use super::*; me!(Many: Batch, Text, ()); impl Batch for Many { type One = Postgres; fn items(_: &Text) -> Vec<(String, plugin_postgres::DatabaseConfig)> { vec![] } } } // many of something that is no node
#[cfg(feature = "m14")] mod m14 { use super::*; form! { #[component(Operation, on = Postgres, name = "x", about = "y")] pub struct NoSend { a: i64 } } // a node that is no operation
    fn plugin(w: &mut engine::World) -> Result<(), Fault> { w.node::<NoSend>()?; Ok(()) } }
#[cfg(feature = "m15")] mod m15 { use super::*; form! { pub struct Pay { cents: i64 } } // an unknown end told as a failure of the author's own making
    impl Operation<Postgres> for Pay { type Does = does::Write; type Output = Json; const KEY: &'static str = "pay";
        async fn send(&self, _: &plugin_postgres::Pg, cx: &Inside<does::Write>) -> Result<Json, Miss> { net::call(cx, "bank", "pay")?; bad("cannot read it") } } }
#[cfg(feature = "m9")] pub mod m9 { use super::*; pub struct Shout; impl Component for Shout { type Kind = kind::Call; type Config = Text; type Needs = (); const KEY: &'static str = "Bad Key"; fn metadata() -> Metadata { Metadata::new("", "") } } // a bad key
    impl Call for Shout { type Output = (); async fn run(_: Text, _: &(), _: &Cx) -> Result<(), Fault> { Ok(()) } }
    pub fn plugin(w: &mut engine::World) -> Result<(), Fault> { w.node::<Shout>()?; Ok(()) } }
