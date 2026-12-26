use form::{form, Secret};
#[form(by(on: bool))] enum T { #[when(on)] A { tools: String }, B }
#[form(by(on: bool))] enum U { #[when(on)] A { tools: String }, B }
#[form] struct S { on: bool, #[cases] t: T, #[cases] u: U }
fn main() {}
