use form::form;
#[form] struct S { #[ask(accept = ["image/*"])] a: String }
fn main() {}
