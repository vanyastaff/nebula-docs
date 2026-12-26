use form::form;
#[form] struct S { #[ask(default = 0.7, range = 0.0..=0.5)] a: f64 }
fn main() {}
