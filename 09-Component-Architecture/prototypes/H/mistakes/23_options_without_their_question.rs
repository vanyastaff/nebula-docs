use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Pick2 { schema: Option<String>, #[form(options = Tables)] table: String }
