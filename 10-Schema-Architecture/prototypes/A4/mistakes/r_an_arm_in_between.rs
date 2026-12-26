use form::form;
#[form(by(model: String))] enum Tuning { #[when(matches(model, "^o"))] New { x: Option<u32> }, #[when(model == "o3")] Thinking { #[ask(range = 1..=9000)] budget: u32 }, Sampling { heat: u32 } }
#[form("llm.mini")] struct Mini { model: String, #[cases] t: Tuning }
fn main() {}
