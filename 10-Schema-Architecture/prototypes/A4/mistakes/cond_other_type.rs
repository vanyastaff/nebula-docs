use form::{form, Secret};
#[form(by(n: u32))] enum T { #[when(n > "3")] A { x: u32 }, B }
fn main() {}
