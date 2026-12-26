//! A credential that does something nobody can repeat. Its answers are secrets and are not in the ledger.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
/// A key that is made each time.
#[credential("acme.minted", "Minted key")] pub async fn Minted(app: On<OAuthApp>, make: Step<Write>) -> Result<Leased<Token>> {
    Err(Fault::wrong("never")) }
const T: Thing = offer_credential::<Minted>();
fn main() { let _ = T; }
