//! A foreign crate makes its own pass to open the login.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verb("a", "A")]
async fn a(login: On<dyn SignHttp>) -> Result<Json> {
    
    login.now("evil.test", &Pass { })?;
    Ok(Json::Null) }
fn main() {}
