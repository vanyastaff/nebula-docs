use form::{form, Secret};
#[form(by(key: Secret))] enum T { #[when(matches(key, "^sk"))] A { x: u32 }, B }
fn main() {}
