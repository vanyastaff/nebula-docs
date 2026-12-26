use form::form;
#[form(by(model: String))] enum Tuning { #[when(model == "o3")] Thinking { #[ask(range = 1..=100)] budget: u32 }, Sampling { heat: u32 } }
#[form("llm.mini")] struct Mini { model: String, #[cases] t: Tuning }
fn main() {}
