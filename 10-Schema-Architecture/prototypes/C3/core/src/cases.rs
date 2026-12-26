//! From B: documents beside a form with what this server says about them. A client without Rust reads
//! the same file; and a check that judges otherwise under its old name is found by it.
use crate::{Kinds, Moves, Goal, Rooted, Tree, check, plan, preflight};
use serde_json::{Value, json};
use std::path::Path;

/// `[{"document": .., "sources": [..], "says": [..]}]`. The author writes documents; a case without
/// `says` gets today's answer when `CASES=1` is set. An answer that is there is never rewritten.
/// Besides: the form is admitted, it goes over to itself, and `preflight` has nothing to tell.
#[track_caller]
pub fn assert_admitted<T: Rooted>(kinds: &Kinds, cases: &Path) {
    let (form, mut bad) = (&T::edition().form, vec![]);
    for f in T::edition().admit(kinds) {
        bad.push(format!("not admitted: {f:?}"))
    }
    for g in plan(kinds, form, form, &Moves::default(), Goal::Upgrade).gaps {
        bad.push(format!("does not fit itself: {g:?}"))
    }
    for (id, g) in preflight::<T>(kinds) {
        bad.push(format!("since {id}: {} {} {}", g.at, g.code, g.what))
    }
    let text = std::fs::read_to_string(cases).unwrap_or_else(|e| panic!("{}: {e}", cases.display()));
    let mut all: Vec<Value> = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
    let (write, mut new) = (std::env::var("CASES").is_ok(), false);
    for (i, c) in all.iter_mut().enumerate() {
        let sources = serde_json::from_value(c.get("sources").cloned().unwrap_or(json!([])));
        let read = sources.map_err(|e| e.to_string()).and_then(|s| Tree::read(c["document"].clone(), s));
        let says = match read {
            Err(e) => json!([e]),
            Ok(t) => match check(form, kinds, t) {
                Err(r) => json!(r.lines()),
                Ok(v) if v.report.waiting.is_empty() => json!({"aside": v.report.aside}),
                Ok(v) => json!({"aside": v.report.aside, "waits": v.report.waiting.len()}),
            },
        };
        match c.get("says") {
            None if write => (c["says"], new) = (says, true),
            None => bad.push(format!("case {i} has no answer: CASES=1 writes {says}")),
            Some(was) if *was != says => bad.push(format!("case {i} said {was} and says {says}")),
            _ => {}
        }
    }
    if new {
        let text = serde_json::to_string_pretty(&all).unwrap_or_default() + "\n";
        std::fs::write(cases, text).unwrap_or_else(|e| panic!("{e}"))
    }
    assert!(bad.is_empty(), "{}:\n{}", T::ID, bad.join("\n"));
}
