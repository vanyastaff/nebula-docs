#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct A {
    name: String,
    #[ask(when(name > "b"))]
    x: Option<String>,
}
fn main() {}
