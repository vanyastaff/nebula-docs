//! Prints the documents of the report.
use app::forms::t4::*;
use form::*;
use serde_json::json;
#[test]
fn show() {
    let d = Draft { form: Some(current(&[], Chat::SHAPE).1), ..Draft::new(json!({"model": null, "prompt": "Sort these", "options": {"effort": "high", "temperature": 2}})) }.expression("/model", "$input.model");
    let r = check::<Chat>(d); println!("{}\n{:?}\n{:?}", serde_json::to_string(&r.draft).unwrap(), r.cases, r.notes);
    println!("{}", describe(Options::SHAPE)); println!("{}", lock_text("llm.chat", 1, Chat::SHAPE));
    let k = check::<app::forms::t3::Auth>(Draft::new(json!({"mode": "bearer", "value": {"token": "x"}}))); println!("{}", serde_json::to_string(&k.draft).unwrap());
}
