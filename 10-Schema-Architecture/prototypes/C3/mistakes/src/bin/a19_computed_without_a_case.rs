use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
#[form(computed)]
enum E {
    A { a: String },
    B { b: String },
}
#[derive(Form)]
#[form(id = "x", unreleased)]
struct X {
    m: String,
    #[ask(case(A: when(m == "a")))]
    e: E,
}
#[derive(Form)]
#[form(id = "y", unreleased)]
struct Y {
    e: E,
}
fn main() {}
