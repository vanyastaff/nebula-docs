//! A body takes the password of a login and hands it back.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
#[verbs] impl A for On<HttpApi> { #[verb("a", "A")]
async fn a(&self, login: On<BasicAuth>) -> Result<String> {
    let Json::Clear(q) = login.name("password") else { return Err(Fault::wrong("no")) };
    Ok(q.0) } }
fn main() {}
