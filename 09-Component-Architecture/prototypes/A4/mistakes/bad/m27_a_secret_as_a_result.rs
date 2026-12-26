//! A component hands back a secret that a service gave it.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
#[derive(Form)] pub struct Made { id: String, secret: Sealed }
#[verbs] impl A for On<HttpApi> { #[verb("a", "A")]
async fn a(&self, make: Step<Write>) -> Result<Made> { self.send(make, post("/keys")).await?.json() } }
plugin! { key: "m", lock: "bad/empty.lock", actions: [A for HttpApi] }
fn main() {}
