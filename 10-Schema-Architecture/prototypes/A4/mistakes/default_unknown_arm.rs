use form::{form, Secret};
#[form] enum M { Get, Post }
#[form] struct A { #[ask(default = M::Gett)] method: M }
fn main() {}
