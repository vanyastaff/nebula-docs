use form::form;
#[form] enum E { #[ask(range = 1..=5)] A { x: u32 }, B }
fn main() {}
