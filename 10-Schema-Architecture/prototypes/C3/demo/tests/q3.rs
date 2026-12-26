//! Question 3, the part about strangers: `cargo test -p demo --test q3`. A rule that can wait, written
//! outside of the core in one file. The numbers of 300 forms: `sh cost/q3.sh`.
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;

/// "At least two of these": it says yes or no as soon as nothing open can change that.
struct AtLeastTwo;
impl Kind for AtLeastTwo {
    fn id(&self) -> &'static str { "guest.at_least_two" }
    fn rev(&self) -> u32 { 1 }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> { stands(a, &["fields"], on, &["record"]) }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let all: Vec<_> = look.names().iter().map(|n| look.given(n)).collect();
        let yes = all.iter().filter(|g| matches!(g, Ok(true))).count();
        let open = all.iter().filter(|g| g.is_err()).count();
        match yes {
            2.. => Ok(()),
            n if n + open < 2 => Err(Fault::new("guest.at_least_two", a.clone()).into()),
            _ => Err(Stop::Waits),
        }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit { if old == new { Fit::Fits } else { Fit::CannotSay } }
    fn json_schema(&self, _: &Value) -> Say { Say::Looser(json!({}), "at least two of the fields") }
    fn rank(&self, _: &Value) -> Option<Rank> { None }
    fn samples(&self) -> Vec<Value> { vec![json!(["a", null, "b"]), json!([null, null, "b"]), json!([null, "a", null])] }
}
/// The same, but it treats what is open as missing. The three-answer law names it.
struct Hasty;
impl Kind for Hasty {
    fn id(&self) -> &'static str { "guest.hasty" }
    fn rev(&self) -> u32 { 1 }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> { AtLeastTwo.accepts(a, on) }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let yes = look.names().iter().filter(|n| matches!(look.given(n), Ok(true))).count();
        if yes > 1 { Ok(()) } else { Err(Fault::new("guest.hasty", a.clone()).into()) }
    }
    fn compare(&self, _: &Value, _: &Value) -> Fit { Fit::CannotSay }
    fn json_schema(&self, _: &Value) -> Say { Say::Looser(json!({}), "") }
    fn rank(&self, _: &Value) -> Option<Rank> { None }
    fn samples(&self) -> Vec<Value> { AtLeastTwo.samples() }
}
/// It reads a field that its arguments do not name.
struct Peeks;
impl Kind for Peeks {
    fn id(&self) -> &'static str { "guest.peeks" }
    fn rev(&self) -> u32 { 1 }
    fn accepts(&self, _: &Value, _: &On<'_>) -> Result<(), String> { Ok(()) }
    fn check(&self, _: &Value, look: &Sees<'_>) -> Result<(), Stop> { look.field("/c").map(|_| ()) }
    fn compare(&self, _: &Value, _: &Value) -> Fit { Fit::CannotSay }
    fn json_schema(&self, _: &Value) -> Say { Say::Looser(json!({}), "") }
    fn rank(&self, _: &Value) -> Option<Rank> { None }
    fn samples(&self) -> Vec<Value> { vec![] }
}
fn form(id: &str, fields: Value, k: &Kinds) -> Form {
    let f = |n: &str| json!({"key": n, "absent": "nothing", "shape": {"is": "text"}});
    Form::from_json(&json!({"record": [f("a"), f("b"), f("c")], "checks": [{"id": id, "args": {"fields": fields}}]})).unwrap().freeze(k).unwrap()
}
#[test]
fn q3_a_strangers_rule_can_wait() {
    let k = Kinds::core().with(AtLeastTwo).with(Hasty).with(Peeks);
    let f = form("guest.at_least_two", json!(["/a", "/b", "/c"]), &k);
    assert_eq!(lint(&f, &k), []);
    let say = |d: Value, p: &str| {
        let s = if p.is_empty() { json!([]) } else { json!([{"kind": "expression", "path": p, "text": "$x"}]) };
        check(&f, &k, Tree::read(d, from_value(s).unwrap()).unwrap()).map(|v| v.report.waiting.len()).map_err(|r| r.lines())
    };
    assert_eq!(say(json!({"a": "1", "b": "2"}), ""), Ok(0));
    assert_eq!(say(json!({"a": "1"}), ""), Err(vec![" guest.at_least_two".into()]));
    assert!(say(json!({"a": "1", "b": null}), "/b").is_ok_and(|n| n > 0));
    assert_eq!(say(json!({"b": null}), "/b"), Err(vec![" guest.at_least_two".into()]));
    // The core finds a rule that answers too early, and one that reads what it does not name.
    let e = std::panic::catch_unwind(|| form("guest.hasty", json!(["/a", "/b", "/c"]), &Kinds::core().with(Hasty)));
    let e = e.unwrap_err().downcast::<String>().unwrap();
    assert!(e.contains("a_check_breaks_its_word") && e.contains("decides before"), "{e}");
    let f = form("guest.peeks", json!(["/a"]), &k);
    let r = check(&f, &k, json!({"c": "x"}).into()).unwrap_err();
    assert_eq!(r.lines(), [" reads_what_it_does_not_name"]);
}
