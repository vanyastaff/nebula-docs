#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct A {
    #[ask(by_hand, fixed)]
    x: String,
}
fn main() {}
