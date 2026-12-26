//! A dropdown that asks a connection the verb does not have.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, #[options(plug_more::sql::tables)] table: String) -> Result<String> { Ok(table) } }
const V: &[Entry] = <On<Github> as A>::VERBS;
fn main() {}
