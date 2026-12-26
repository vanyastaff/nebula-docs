use nebula_form::*;
use nebula_form_derive::Form;
/// `limt` is mistyped.
#[derive(Form)]
#[form(id = "x", unreleased)]
struct X {
    #[ask(limt = 1..=5)]
    n: u32,
}
fn main() {}
