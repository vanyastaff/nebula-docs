#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct A {
    #[ask(each(limit = 1..=9))]
    x: u32,
}
fn main() {}
