use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(DELETE "/x/{id}", same)] struct A { ident: String }
