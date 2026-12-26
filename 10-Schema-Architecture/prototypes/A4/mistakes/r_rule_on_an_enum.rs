use form::form;
#[form(ordered(a, b))] enum E { A { a: u32, b: u32 } }
fn main() {}
