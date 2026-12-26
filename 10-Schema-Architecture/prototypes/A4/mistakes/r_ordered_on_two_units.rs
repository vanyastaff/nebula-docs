use form::form;
#[form(ordered(a, b))] struct S { a: form::Date, b: u32 }
fn main() {}
