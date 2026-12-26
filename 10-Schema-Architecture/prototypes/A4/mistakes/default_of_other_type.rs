use form::{form, Secret};
#[form] struct A { #[ask(default = "many")] attempts: u32 }
fn main() {}
