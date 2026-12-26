//! A secret that promises an ability it does not have.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[derive(Secret)] #[secret("acme.key", dyn SignHttp)] pub struct AcmeKey { key: Sealed }
fn main() {}
