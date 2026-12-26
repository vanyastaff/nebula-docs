use nebula_form::*;
use nebula_form_derive::Form;
/// C8: a flat group brings a key that is here already.
#[derive(Form)]
struct Page {
    limit: u32,
}
#[derive(Form)]
#[form(id = "x", unreleased)]
struct X {
    limit: u32,
    #[ask(flat)]
    page: Page,
}
fn main() {}
