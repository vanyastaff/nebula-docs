use form::form;
#[form(by(on: bool))] enum E { #[when(on)] A { x: u32 }, B }
#[form] struct S { on: bool, #[cases] #[ask(default = E::B)] e: E }
fn main() {}
