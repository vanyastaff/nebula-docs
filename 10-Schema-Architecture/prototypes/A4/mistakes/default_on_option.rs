use form::{form, Secret};
#[form] struct A { #[ask(default = 3)] attempts: Option<u32> }
fn main() {}
