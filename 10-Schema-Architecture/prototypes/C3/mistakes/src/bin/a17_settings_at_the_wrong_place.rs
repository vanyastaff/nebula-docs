use nebula_form::*;
use nebula_form_derive::Form;
/// `#[form(nobody(..))]` on a variant, `#[form]` on a field, `#[ask]` on a struct (people 2).
#[derive(Form)]
enum E {
    #[form(nobody(a))]
    A {
        a: String,
    },
    B,
}
#[derive(Form)]
struct X {
    #[form(limit = 1..=5)]
    n: u32,
}
#[derive(Form)]
#[ask(limit = 1..=5)]
struct Y {
    n: u32,
}
fn main() {}
