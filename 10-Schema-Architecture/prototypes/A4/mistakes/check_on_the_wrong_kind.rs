use form::{form, Secret};
#[form] struct A { #[ask(with(acme::IBAN))] amount: u32 }
fn main() {}
