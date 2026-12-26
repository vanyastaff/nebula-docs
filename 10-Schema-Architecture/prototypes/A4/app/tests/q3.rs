//! Question 3 of the final, the part of a rule from another crate that has to wait. The rest is `sh q3.sh`.
use form::{Draft, Fact, Heard, Kind, Laws, Lit, Node, Report, Str, Word, check, form};
use serde_json::{Value, json};
/// A plugin's own rule: the sum of two fields is at most `max`. One file, nothing in the crate changes. It may answer before everything is there.
const ARGS: Lit = Lit::List(form::Seq::S(&[Lit::Text(Str::S("a")), Lit::Text(Str::S("b")), Lit::Int(10)]));
fn test(l: &Lit, n: &Node) -> Option<bool> {
    let (Lit::List(l), Node::Record(f)) = (l, n) else { return None };
    let [Lit::Text(a), Lit::Text(b), Lit::Int(max)] = &**l else { return None };
    match (f.get(a)?, f.get(b)?) { (Node::Int(a), Node::Int(b)) => Some(a + b <= *max), (Node::Int(x), Node::Wait) | (Node::Wait, Node::Int(x)) if x > max => Some(false), _ => None }
}
static SUM: Word = Word::limit("acme.sum@1", &[Kind::Record], Laws { test, implies: |a, b| a == b, schema: |_, _| None, args: |l| matches!(l, Lit::List(l) if l.len() == 3) });
#[form(with(Fact { word: Heard::Known(&SUM), arg: ARGS }))] struct Two { a: u32, b: u32 }
fn codes(r: &Report<Two>) -> Vec<String> { r.notes.iter().map(|n| format!("{} {}", n.at, n.code)).collect() }
#[test]
fn q3_a_rule_of_another_crate_that_waits() {
    let d = |a: u32| Draft::new(json!({"a": a, "b": null})).expression("/b", "$x");
    assert_eq!(codes(&check(Draft::new(json!({"a": 7, "b": 7})))), [" acme.sum@1"]);
    assert_eq!(codes(&check(d(11))), [" acme.sum@1"]); // decided although `b` is computed
    let v = check::<Two>(d(7)).valid.unwrap(); assert_eq!(v.later(), [(String::new(), "acme.sum@1".to_owned())]);
    assert_eq!(codes(&v.fill(&[("/b".to_owned(), json!(7))].into())), [" acme.sum@1"]);
    assert!(check::<Two>(d(3)).valid.unwrap().fill(&[("/b".to_owned(), Value::from(7))].into()).valid.is_some());
    println!("q3 rule of another crate: 1 file, 0 changes in the crate; it waits, is said to wait, is judged at the run, and may answer early; a forgotten law is E0063 (mistakes/a_limit_without_its_laws)");
}
