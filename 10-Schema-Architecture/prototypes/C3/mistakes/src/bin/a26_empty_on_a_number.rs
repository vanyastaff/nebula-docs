#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct A {
    #[ask(empty)]
    n: u32,
}
fn main() {}
