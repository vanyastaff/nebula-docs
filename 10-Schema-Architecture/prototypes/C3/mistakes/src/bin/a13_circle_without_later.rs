#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
struct Block {
    links: Vec<Link>,
}
#[derive(Form)]
struct Link {
    block: Option<Box<Block>>,
}
fn main() {}
