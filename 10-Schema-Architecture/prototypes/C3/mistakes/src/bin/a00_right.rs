#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
#[derive(Form)]
#[form(id = "send", unreleased)]
struct Send {
    path: String,
    #[ask(absent = Speed::Slow)]
    speed: Speed,
    #[ask(absent = 3, limit = 1..=10)]
    max_attempts: u32,
    token: Secret,
}
#[derive(Form)]
enum Speed {
    Slow,
    Fast,
}
fn main() {
    seal::<Send>("forms/send.json".as_ref(), &Kinds::core()).unwrap();
}
