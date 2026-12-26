use form::{form, Secret};
#[form(by(on: bool))] enum T { #[when(on)] A { limit: String }, B { limit: u32 } }
#[form] struct S { on: bool, #[cases] t: T }
fn main() {}
