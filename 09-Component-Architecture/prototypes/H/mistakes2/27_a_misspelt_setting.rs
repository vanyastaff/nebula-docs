use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct F { #[form(hots = "url")] auth: Auth, url: String }
