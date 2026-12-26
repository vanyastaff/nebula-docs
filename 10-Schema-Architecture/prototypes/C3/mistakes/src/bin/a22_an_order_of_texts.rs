use nebula_form::*;
use nebula_form_derive::Form;
/// people 1.
#[derive(Form)]
#[form(id = "x", unreleased, rule(ordered(a, b)))]
struct X {
    a: String,
    b: String,
}
fn main() {}
