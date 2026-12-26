//! Answers of this server to a few documents of one form, as a file beside the form. A client in another language runs it, and so does the next
//! build: a check that means something else under the same id has another answer to one of them. (Test vectors per form: entrant B.)
use crate::{Known, doc, table::Ref, walk::check_shape};
use crate::{node::Draft, table::Shape};
use serde_json::{Value, json};
use std::sync::Arc;

fn answers(s: &Ref, d: Draft) -> Value { check_shape(s.clone(), d).notes.iter().filter(|n| n.error).map(|n| json!([n.at, n.code])).collect() }
/// `{"form": .., "cases": [{"draft": .., "errors": [[at, code]..]}]}`
pub fn cases(s: &'static Shape, drafts: &[Draft]) -> Value {
    json!({"form": doc::describe(s), "cases": drafts.iter().map(|d| json!({"draft": d, "errors": answers(&Ref::Const(s), d.clone())})).collect::<Vec<_>>()})
}
/// Which stored cases this process answers otherwise. Secrets do not belong in such a file.
pub fn recheck(file: &Value, known: &Known) -> Result<Vec<String>, String> {
    let s = Ref::Own(Arc::new(doc::parse(&file["form"], known)?));
    let mut out = vec![];
    for (n, c) in file["cases"].as_array().into_iter().flatten().enumerate() {
        let now = answers(&s, serde_json::from_value(c["draft"].clone()).map_err(|e| e.to_string())?);
        if now != c["errors"] { out.push(format!("case {n}: the file says {}, this server says {now}", c["errors"])) }
    }
    Ok(out)
}
