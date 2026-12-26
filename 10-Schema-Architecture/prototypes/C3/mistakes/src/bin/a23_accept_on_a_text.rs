use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
#[form(id = "x", unreleased)]
struct X {
    #[ask(accept("image/*"))]
    a: String,
}
fn main() {}
