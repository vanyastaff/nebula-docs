#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
#[form(computed)]
enum P {
    A { x: String },
    B { x: u32 },
}
#[derive(Form)]
struct A {
    on: bool,
    #[ask(case(A: when(on), B: otherwise))]
    p: P,
}
fn main() {}
