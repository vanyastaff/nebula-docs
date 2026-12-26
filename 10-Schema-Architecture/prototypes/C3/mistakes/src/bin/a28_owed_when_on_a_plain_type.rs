#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct A {
    on: bool,
    #[ask(must(on))]
    x: String,
}
fn main() {}
