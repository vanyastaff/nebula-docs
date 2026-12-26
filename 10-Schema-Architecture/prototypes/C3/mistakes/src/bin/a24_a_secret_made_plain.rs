#![allow(dead_code)]
use nebula_form::*;
use nebula_form_derive::Form;
/// people 9: `token` was a `Secret`; `breaks` does not help.
#[derive(Form)]
#[form(id = "send", sealed = "forms/send.json")]
struct Send {
    path: String,
    #[ask(absent = Speed::Slow)]
    speed: Speed,
    #[ask(absent = 3, limit = 1..=10)]
    max_attempts: u32,
    #[ask(breaks = "we trust everybody")]
    token: String,
}
#[derive(Form)]
enum Speed {
    Slow,
    Fast,
}
fn main() {}
