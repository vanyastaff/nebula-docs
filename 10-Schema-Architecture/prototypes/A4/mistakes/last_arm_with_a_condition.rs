use form::{form, Secret};
#[form(by(on: bool))] enum T { #[when(on)] A { x: u32 }, #[when(!on)] B }
fn main() {}
