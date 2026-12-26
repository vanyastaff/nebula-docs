use form::{form, Secret};
#[form] struct A { #[ask(default = 30, range = 1..=5)] attempts: u32 }
fn main() {}
