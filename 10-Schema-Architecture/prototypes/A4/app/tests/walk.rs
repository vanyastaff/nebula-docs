#![allow(dead_code)]
//! Check, sources, secrets, typed value, disclosure.
use app::forms::{mixed::*, output::*, t1::*, t10::*, t3::*, t4::*, t7::*, t8::*};
use form::{Defect, Draft, Form, Known, Node, Note, Patch, Report, Secret, Shape, check, check_shape, describe, parse};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn codes(n: &[Note]) -> Vec<(&str, &str)> { n.iter().filter(|n| n.error).map(|n| (n.at.as_str(), n.code.as_str())).collect() }
fn warned(n: &[Note]) -> Vec<(&str, &str, &str)> { n.iter().filter(|n| !n.error).map(|n| (n.at.as_str(), n.code.as_str(), n.arm.as_deref().unwrap_or(""))).collect() }
fn take<T: Form>(r: Report<T>) -> T { let v = r.valid.unwrap_or_else(|| panic!("{:?}", r.notes)); v.ready().unwrap().take().unwrap() }

#[test]
fn t1_only_a_path_and_the_code_gets_everything() {
    let v = take(check::<RequestInput>(Draft::new(json!({"path": "/orders/42"}))));
    assert_eq!(v, RequestInput { method: HttpMethod::Get, path: "/orders/42".into(), query: vec![], headers: vec![], body: Body::None, idempotency_key: None, accept_rejections: false, max_attempts: 3 });
    let v = take(check::<RequestInput>(Draft::new(json!({"path": "/", "body": {"mode": "json", "value": {"json": null}}}))));
    assert_eq!(v.body, Body::Json { json: Value::Null });
}
#[test]
fn t1_all_mistakes_at_once() {
    let r = check::<RequestInput>(Draft::new(json!({"method": "GOT", "max_attempts": 40, "body": {"mode": "text", "value": {}}, "colour": 1, "headers": [{"name": "a", "value": "1"}, {"name": "a", "value": "2"}]})));
    assert_eq!(codes(&r.notes), [("/body/value/text", "required"), ("/colour", "unknown_field"), ("/headers", "unique_by"), ("/max_attempts", "range"), ("/method", "unknown_choice"), ("/path", "required")]);
}
#[test]
fn numbers_of_the_rust_type_are_checked_before_the_code() { // the judge's panic: `budget: -1` on a u32
    let r = check::<Chat>(Draft::new(json!({"model": "o3", "prompt": "x", "options": {"effort": "low", "budget": -1}})));
    assert_eq!(codes(&r.notes), [("/options/budget", "range")]);
    assert_eq!(take(check::<Chat>(Draft::new(json!({"model": "o3", "prompt": "x", "options": {"effort": "low", "budget": 5000.0}})))).options.tuning, Tuning::Thinking { effort: Effort::Low, budget: 5000 });
}
#[test]
fn a_kind_whose_take_disagrees_is_an_error_and_not_a_panic() {
    #[derive(Debug)] struct Bad;
    impl Form for Bad { const KIND: form::Kind = form::Kind::Text; const SHAPE: &'static Shape = &Shape::Text; fn take(_: Node) -> Result<Self, Defect> { Err(Defect("no".into())) } }
    assert_eq!(check::<Bad>(Draft::new(json!("x"))).valid.unwrap().ready().unwrap().take().unwrap_err(), Defect("no".into()));
}
#[test]
fn t4_a_condition_through_a_nested_struct() {
    let doc = |m: &str| Draft::new(json!({"model": m, "prompt": "hi", "options": {"effort": "high", "temperature": 2, "tools": []}}));
    let r = check::<Chat>(doc("o3"));
    assert_eq!(r.aside, ["/options/temperature"]);
    assert_eq!(take(r).options.tuning, Tuning::Thinking { effort: Effort::High, budget: 4096 });
    let r = check::<Chat>(doc("gpt-4o"));
    assert_eq!(r.aside, ["/options/effort"]);
    let o = take(r).options;
    assert_eq!((o.tuning, o.tools), (Tuning::Sampling { temperature: 2 }, Some(vec![])));
    let r = check::<Chat>(doc("o1-mini")); // `#[when]` on one field
    assert_eq!(r.aside, ["/options/effort", "/options/tools"]);
    assert_eq!(take(r).options.tools, None);
}
#[test]
fn t7_t8_t10() {
    let f = take(check::<Filter>(Draft::new(json!({"mode": "all", "value": {"of": [{"mode": "is", "value": {"field": "a", "value": {"$expr": "x"}}}, {"mode": "not", "value": {"of": {"mode": "any", "value": {"of": []}}}}]}}))));
    assert_eq!(f, Filter::All { of: vec![Filter::Is { field: "a".into(), value: json!({"$expr": "x"}) }, Filter::Not { of: Box::new(Filter::Any { of: vec![] }) }] });
    let deep = check::<Filter>(Draft::new(json!({"mode": "all", "value": {"of": [{"mode": "any", "value": {"of": [{"mode": "is", "value": {"field": 1}}]}}]}})));
    assert_eq!(codes(&deep.notes), [("/value/of/0/value/of/0/value/field", "wrong_kind"), ("/value/of/0/value/of/0/value/value", "required")]);
    let a = take(check::<Folder>(Draft::new(json!({"name": "a", "files": [{"title": "t", "attached": [{"name": "b"}]}]}))));
    assert_eq!(a.files[0].attached[0].name, "b");

    let env = take(check::<Environment>(Draft::new(json!({"A/B": {"mode": "plain", "value": {"text": "x"}}, "N": {"mode": "number", "value": {"value": 3}}}))));
    assert_eq!((env["A/B"].clone_text(), &env["N"]), ("x".to_owned(), &EnvValue::Number { value: 3 }));
    let bad = check::<Environment>(Draft::new(json!({"A/B": {"mode": "plain", "value": {"text": 1}}})));
    assert_eq!(codes(&bad.notes), [("/A~1B/value/text", "wrong_kind")]);
    let lines = check::<Lines>(Draft::new(json!([{"sku": "a", "count": 0}, {"sku": "b", "count": 2}])));
    assert_eq!(codes(&lines.notes), [("/0/count", "range")]);

    assert_eq!(take(check::<Pool>(Draft::new(json!({})))), Pool { min: 0, max: 10, wait_ms: 30_000, tls: Tls::Verify { extra_roots: vec![] } });
    assert_eq!(codes(&check::<Pool>(Draft::new(json!({"min": 20}))).notes), [("", "ordered")]);
}
trait Text { fn clone_text(&self) -> String; }
impl Text for EnvValue { fn clone_text(&self) -> String { match self { EnvValue::Plain { text } => text.clone(), _ => String::new() } } }

fn payout() -> Draft {
    Draft::new(json!({"db": null, "sql": "select 1", "strict": false, "receivers": [
        {"id": "1", "channel": "bank", "iban": "GB82 WEST 1234 5698 7654 32"}, {"id": "2", "channel": "webhook", "url": null, "sign": "s3cret-hook"}], "auth": {"mode": "bearer", "value": {"token": "s3cret-token"}}, "when": "0 5 * * 1"}))
        .using("/db", "main", "postgres.database").expression("/receivers/1/url", "$env.hook")
}
#[test]
fn the_mixed_form_from_draft_to_code() {
    let r = check::<Payout>(payout());
    assert!(r.notes.is_empty(), "{:?}", r.notes);
    assert_eq!(r.secrets.iter().map(|s| (s.at.as_str(), s.secret.reveal())).collect::<Vec<_>>(), [("/auth/value/token", "s3cret-token"), ("/receivers/1/sign", "s3cret-hook")]);
    assert!(!format!("{r:?} {}", serde_json::to_string(&r.draft).unwrap()).contains("s3cret"));
    let v = r.valid.unwrap();
    assert_eq!(v.waits(), [("/receivers/1/url".to_owned(), true)]);
    let v = v.ready().err().expect("something waits, so there is no value for the code yet");
    let p = take(v.fill(&BTreeMap::from([("/receivers/1/url".into(), json!("https://x/{{ $secrets.key }}"))])));
    assert!(matches!(&p.receivers[0].target, Target::Bank { iban } if iban.starts_with("GB")));
    assert!(matches!(&p.receivers[1].target, Target::Hook { url, sign } if url == "https://x/{{ $secrets.key }}" && sign.reveal() == "s3cret-hook"));
    assert_eq!((p.db.id.as_str(), p.when.unwrap().minute.as_str()), ("main", "0"));
}
#[test]
fn three_wrong_rows_give_three_findings() {
    let row = |i: u32| json!({"id": i.to_string(), "channel": "mail"});
    let mut d = payout(); d.sources.truncate(1);
    d.data["receivers"] = json!([row(1), row(2), row(3)]);
    assert_eq!(codes(&check::<Payout>(d.clone()).notes), [("/receivers/0/address", "required"), ("/receivers/1/address", "required"), ("/receivers/2/address", "required")]);
    // the same when each row decides by an expression: 20 rows with 4 arms are 80 looks and not 4^20
    let rows: Vec<Value> = (0..20).map(|i| json!({"id": i.to_string(), "channel": null, "iban": "nonsense", "url": 5})).collect();
    d.data["receivers"] = json!(rows);
    for i in 0..20 { d = d.expression(&format!("/receivers/{i}/channel"), "$x") }
    let r = check::<Payout>(d);
    assert_eq!(codes(&r.notes).len(), 20);
    assert_eq!(codes(&r.notes)[0], ("/receivers/0/target", "no_arm_fits"));
}
#[test]
fn s17_a_row_reads_the_row_the_outer_record_and_the_chosen_arm() {
    let mut d = payout(); d.data["strict"] = json!(true);
    let r = check::<Payout>(d);
    assert_eq!(codes(&r.notes), [("/receivers/0/iban", "acme.iban@1")]); // strict asks for a German one
    assert_eq!(r.notes[0].args, json!("DE"));
}

// ---------- the judge's question ----------
/// The channel is an expression. A signing key and an iban lie in arms that may or may not hold; a mail copy too.
#[test]
fn the_deciding_value_is_an_expression_and_a_stale_password_lies_in_an_arm() {
    let mut d = payout(); d.sources.truncate(1);
    d.data["receivers"] = json!([{"id": "7", "channel": null, "iban": "DE00", "url": "https://x", "sign": "stale-pass", "copy": 5}]);
    let d = d.expression("/receivers/0/channel", "$node.kind");
    let r = check::<Payout>(d);
    // before the run: every arm that can still hold was read. Three arms are wrong, the hook arm is right: warnings.
    assert_eq!(codes(&r.notes), []);
    assert_eq!(warned(&r.notes), [("/receivers/0/address", "required", "mail"), ("/receivers/0/copy", "wrong_kind", "mail"), ("/receivers/0/iban", "acme.iban@1", "bank")]);
    // the key is out of the draft, although nobody knows yet whether its arm holds
    assert!(r.secrets.iter().any(|s| s.at == "/receivers/0/sign"));
    assert!(!serde_json::to_string(&r.draft).unwrap().contains("stale-pass"));
    let v = r.valid.unwrap();
    assert_eq!(v.waits(), [("/receivers/0/channel".to_owned(), true)]);
    // after the run, mail: the key is aside, never reaches the code, and the wrong mail arm is an error now
    let run = |arm: &str| check::<Payout>({ let mut d = payout(); d.sources.truncate(1); d.data["receivers"] = json!([{"id": "7", "channel": null, "iban": "DE00", "url": "https://x", "sign": "stale-pass", "copy": 5}]); d.expression("/receivers/0/channel", "$node.kind") }).valid.unwrap().fill(&BTreeMap::from([("/receivers/0/channel".into(), json!(arm))]));
    let r = run("mail");
    assert_eq!(codes(&r.notes), [("/receivers/0/address", "required"), ("/receivers/0/copy", "wrong_kind")]);
    assert_eq!(r.aside, ["/receivers/0/iban", "/receivers/0/sign", "/receivers/0/url"]);
    assert!(r.secrets.iter().any(|s| s.at == "/receivers/0/sign"));
    assert!(!format!("{r:?}").contains("stale-pass"));
    // after the run, webhook: the same key is the value of the code
    assert_eq!(run("webhook").aside, ["/receivers/0/copy", "/receivers/0/iban"]);
    assert!(matches!(&take(run("webhook")).receivers[0].target, Target::Hook { sign, .. } if sign.reveal() == "stale-pass"));
}
#[test]
fn wrong_on_every_way_is_wrong_now() {
    // `strict` waits; both bank arms refuse the number, in the same place
    let mut d = payout(); d.sources.truncate(1);
    d.data["receivers"] = json!([{"id": "1", "channel": "bank", "iban": "GB00"}]); d.data["strict"] = json!(null);
    let r = check::<Payout>(d.expression("/strict", "$x"));
    assert_eq!(codes(&r.notes), [("/receivers/0/iban", "acme.iban@1")]);
    // and one arm that nobody can reach any more is aside already: the webhook key
    let mut d = payout(); d.sources.truncate(1);
    d.data["receivers"] = json!([{"id": "1", "channel": "bank", "iban": "DE89370400440532013000", "sign": "old", "url": null}]); d.data["strict"] = json!(null);
    let r = check::<Payout>(d.expression("/strict", "$x").expression("/receivers/0/url", "$expensive"));
    assert_eq!((r.aside.as_slice(), codes(&r.notes)), (["/receivers/0/sign".to_owned(), "/receivers/0/url".into()].as_slice(), vec![]));
    let v = r.valid.unwrap();
    assert!(!v.plans("/receivers/0/sign") && !v.plans("/receivers/0/url") && v.plans("/receivers/0/iban"));
    assert_eq!(v.waits(), [("/strict".to_owned(), true)]); // what is aside is not computed either
}
#[test]
fn an_expression_of_one_arm_is_not_needed_on_every_way() {
    let mut d = payout(); d.sources.truncate(1);
    d.data["receivers"] = json!([{"id": "1", "channel": null, "address": null, "url": "x", "sign": "k"}]);
    let v = check::<Payout>(d.expression("/receivers/0/channel", "$c").expression("/receivers/0/address", "$a")).valid.unwrap();
    assert_eq!(v.waits(), [("/receivers/0/address".to_owned(), false), ("/receivers/0/channel".into(), true)]);
    let r = v.fill(&BTreeMap::from([("/receivers/0/channel".into(), json!("webhook"))])); // the address is never evaluated
    assert_eq!(r.aside, ["/receivers/0/address"]);
    take(r);
}
/// Law: what is refused before the run is refused after it, whatever the deciding value turns out to be.
#[test]
fn law_before_and_after_agree() {
    let docs = [json!({"iban": "GB00"}), json!({"iban": "DE89370400440532013000"}), json!({"url": "x", "sign": "k"}), json!({"address": "a"}), json!({"address": 1, "iban": 2}), json!({}), json!({"sign": 1})];
    for doc in docs { for strict in [true, false] {
        let make = |ch: Value| { let mut d = payout(); d.sources.truncate(1); let mut row = doc.clone(); row["id"] = json!("1"); row["channel"] = ch; d.data["strict"] = json!(strict); d.data["receivers"] = json!([row]); d };
        let before = check::<Payout>(make(Value::Null).expression("/receivers/0/channel", "$c"));
        let after: Vec<bool> = ["mail", "bank", "webhook"].iter().map(|c| check::<Payout>(make(json!(c))).valid.is_some()).collect();
        assert_eq!(before.valid.is_some(), after.iter().any(|b| *b), "{doc} {strict}"); // exact here: an error now, exactly if every way is wrong
    } }
}

#[test]
fn s6_data_never_becomes_code_a_choice_or_a_component() {
    let evil = json!({"a": "{{ $secrets.x }}", "b": {"$expr": "1"}, "c": {"mode": "json", "value": 1}, "db": {"kind": "use", "id": "main", "of": "postgres.database"}});
    let v = take(check::<RequestInput>(Draft::new(json!({"path": "{{ $secrets.x }}", "body": {"mode": "json", "value": {"json": evil}}}))));
    assert_eq!((v.path.as_str(), v.body), ("{{ $secrets.x }}", Body::Json { json: evil.clone() }));
    let mut d = payout(); d.sources.remove(0); d.data["db"] = json!({"kind": "use", "id": "main", "of": "postgres.database"});
    assert_eq!(codes(&check::<Payout>(d).notes), [("/db", "wrong_kind")]);
    // a result of the run that looks like code or a component is data as well
    let r = check::<RequestInput>(Draft::new(json!({"path": "/", "body": {"mode": "json", "value": {"json": {"x": null}}}})).expression("/body/value/json/x", "$input"));
    let v = r.valid.unwrap();
    assert_eq!(take(v.fill(&BTreeMap::from([("/body/value/json/x".into(), evil.clone())]))).body, Body::Json { json: json!({"x": evil}) });
    let mut d = payout(); d.sources[0] = form::Source::Use { path: "/db".into(), id: "m".into(), of: "mysql".into() };
    assert_eq!(codes(&check::<Payout>(d).notes), [("/db", "other_component")]);
}
#[test]
fn places_that_take_no_expression_and_sources_without_a_place() {
    let mut d = payout(); d.data["sql"] = json!(null); d.data["auth"]["value"]["token"] = json!(null);
    let r = check::<Payout>(d.expression("/sql", "$x").expression("/auth/value/token", "$t").expression("/nowhere", "$y"));
    assert_eq!(codes(&r.notes), [("/auth/value/token", "takes_no_expression"), ("/nowhere", "source_without_place"), ("/sql", "takes_no_expression")]);
}
#[test]
fn a_misspelt_secret_and_a_wrongly_shaped_one_are_secrets() {
    let r = check::<Auth>(Draft::new(json!({"mode": "basic", "value": {"user": "u", "pasword": "hunter2", "password": {"x": "hunter2"}}})));
    assert_eq!(codes(&r.notes), [("/value/password", "wrong_kind"), ("/value/pasword", "unknown_field")]);
    assert!(!format!("{r:?} {:?}", r.draft).contains("hunter2"));
    let r = check::<Auth>(Draft::new(json!({"mode": "bassic", "value": {"password": "hunter2"}})));
    assert!(!format!("{r:?}").contains("hunter2"));
    assert_eq!(codes(&r.notes), [("/mode", "unknown_choice")]);
    let r = check::<Auth>(Draft::new(json!({"mode": "hmac", "value": {"key": "short"}}))); // a rule over a secret, without the secret
    assert_eq!((codes(&r.notes), r.notes[0].args.clone()), (vec![("/value/key", "length")], json!([16, null])));
}
#[test]
fn an_asked_choice_whose_mode_is_an_expression() {
    let r = check::<Auth>(Draft::new(json!({"mode": null, "value": {"user": "u", "password": "hunter2"}})).expression("/mode", "$m"));
    assert_eq!(codes(&r.notes), []); // basic and digest fit
    assert_eq!(r.secrets.len(), 1);
}
#[test]
fn budgets_and_aside_counts() {
    let many: Vec<u32> = (0..30_000).collect();
    let r = check::<Chat>(Draft::new(json!({"model": "gpt", "prompt": "", "options": {"effort": many}}))); // aside, and still counted
    assert_eq!(codes(&r.notes), [("", "too_many_values")]);
}
#[test]
fn aliases_flat_open_output_patch() {
    let s = take(check::<Search>(Draft::new(json!({"text": "a", "size": 10}))));
    assert_eq!((s.paging.page, s.paging.size), (1, 10));
    let w = take(check::<Webhook>(Draft::new(json!({"event": "push", "sender": {"id": 1}}))));
    assert_eq!(w.rest["sender"], json!({"id": 1}));
    assert_eq!(form::Give::give(&Contact { id: "1".into(), name: "n".into(), age: None }), json!({"id": "1", "name": "n", "age": null}));
    let e = take(check::<IssueEdit>(Draft::new(json!({"title": {"mode": "set", "value": "t"}, "body": {"mode": "clear"}}))));
    assert_eq!((e.title, e.body), (Patch::Set("t".into()), Patch::Clear));
    assert!(matches!(take(check::<PayoutEdit>(Draft::new(json!({})))).receivers, Patch::Keep));
}

// ---------- without a Rust type, and old readers ----------
#[test]
fn t13_a_form_made_by_a_person_stored_and_answered_later() {
    let stored = json!({"form_version": 3, "root": {"is": "record", "name": "approval", "items": [
        {"ask": "decision", "type": {"is": "choice", "name": "decision", "wire": "name", "arms": [{"arm": "approve"}, {"arm": "reject"}]}, "view": {"label": "Decision"}},
        {"ask": "refund_to", "type": {"is": "text"}, "absent": "null", "limits": {"acme.iban@1": null}},
        {"cases": "why", "name": "why", "reads": {"decision": "choice"}, "arms": [
            {"arm": "no", "when": {"eq": ["decision", {"arm": "reject"}]}, "items": [{"ask": "reason", "type": {"is": "text"}, "limits": {"length": [10, 2000]}}]}, {"arm": "yes"}]}]}}).to_string();
    let known = Known { words: acme::WORDS, kinds: acme::KINDS };
    let form = form::Ref::Own(std::sync::Arc::new(parse(&serde_json::from_str(&stored).unwrap(), &known).unwrap()));
    let r = check_shape(form.clone(), Draft::new(json!({"decision": "reject", "reason": "too late", "refund_to": "XX"})));
    assert_eq!(codes(&r.notes), [("/reason", "length"), ("/refund_to", "acme.iban@1")]);
    let r = check_shape(form.clone(), Draft::new(json!({"decision": "approve", "reason": "too late"})));
    assert_eq!(r.aside, ["/reason"]);
    let mut f = r.valid.unwrap().ready().ok().unwrap().node().record().unwrap();
    assert_eq!(f.take::<Option<String>>("refund_to").unwrap(), None);
    // without the plugin the same form cannot be checked, and says so
    let bare = form::Ref::Own(std::sync::Arc::new(parse(&serde_json::from_str(&stored).unwrap(), &Known::default()).unwrap()));
    assert_eq!(codes(&check_shape(bare, Draft::new(json!({"decision": "approve", "refund_to": "XX"}))).notes), [("/refund_to", "unknown_limit")]);
}
#[test]
fn the_document_and_back_is_the_same_form() {
    let known = Known { words: acme::WORDS, kinds: acme::KINDS };
    fn diff(a: &Value, b: &Value, at: &str) -> Option<String> { match (a, b) {
        (Value::Object(x), Value::Object(y)) => x.keys().chain(y.keys()).find_map(|k| diff(x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null), &format!("{at}/{k}"))),
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x.iter().zip(y).enumerate().find_map(|(i, (x, y))| diff(x, y, &format!("{at}/{i}"))),
        _ => (a != b).then(|| format!("{at}: {a} | {b}")) } }
    for s in [RequestInput::SHAPE, Auth::SHAPE, Chat::SHAPE, Payout::SHAPE, Pool::SHAPE, PayoutEdit::SHAPE, Filter::SHAPE, Folder::SHAPE, Search::SHAPE, app::notify::Notify::SHAPE] { let d = describe(s); assert_eq!(diff(&describe(&parse(&d, &known).unwrap()), &d, s.title()), None); }
}
#[test]
fn s7_an_old_reader_with_a_new_kind_operator_and_limit() {
    let mut d = describe(Payout::SHAPE);
    let items = d["root"]["items"].as_array_mut().unwrap();
    items.push(json!({"ask": "place", "type": {"is": "hologram", "size": 3}, "absent": "null"}));
    items.push(json!({"ask": "seat", "type": {"is": "text"}, "absent": "null", "limits": {"x.seat": 1}, "view": {"x.sparkle": true}}));
    items.push(json!({"cases": "c", "name": "c", "arms": [{"arm": "a", "when": {"near": ["seat", 3]}, "items": [{"ask": "note", "type": {"is": "text"}}]}, {"arm": "b"}]}));
    let s = parse(&d, &Known { words: acme::WORDS, kinds: acme::KINDS }).unwrap();
    assert_eq!(describe(&s)["root"]["items"][8], d["root"]["items"][8]); // kept as it came
    let s = form::Ref::Own(std::sync::Arc::new(s));
    let with = |k: &str, v: Value| { let mut p = payout(); p.data[k] = v; check_shape(s.clone(), p) };
    // the unknown operator: nobody here can say which arm holds, so nothing is activated, and both arms were still read
    let r = with("place", json!("secret plan"));
    assert_eq!(codes(&r.notes), [("/c", "unknown_rule"), ("/place", "unknown_kind")]);
    assert!(!format!("{r:?}").contains("secret plan")); // it may be a secret for all we know
    assert_eq!(codes(&with("seat", json!("4a")).notes), [("/c", "unknown_rule"), ("/seat", "unknown_limit")]);
    let r = with("place", json!(null));
    assert_eq!((codes(&r.notes), warned(&r.notes)), (vec![("/c", "unknown_rule")], vec![("/note", "required", "a")]));
    assert_eq!(r.cases["/c"], ["a", "b"]);
    let bare = parse(&describe(Payout::SHAPE), &Known { words: acme::WORDS, kinds: &[] }).unwrap(); // the plugin with `cron` is not here
    assert_eq!(codes(&check_shape(form::Ref::Own(std::sync::Arc::new(bare)), payout()).notes), [("/when", "unknown_kind")]);
    let known: Vec<_> = acme::WORDS.iter().map(|w| w.id()).collect();
    assert_eq!(known, ["acme.iban@1", "acme.map_picker@1"]);
}
#[test]
fn laws_of_every_limit() {
    use form::Lit;
    let l = |a: i128, b: i128| Lit::List(vec![Lit::Int(a), Lit::Int(b)].into());
    let t = |s: &str| Lit::Text(s.into());
    let args = [Lit::Null, l(0, 3), l(1, 2), l(2, 9), t("DE"), t("GB"), t("a+"), Lit::List(vec![t("a")].into()), Lit::List(vec![t("a"), t("b")].into())];
    let values = [Node::Int(1), Node::Int(5), Node::Text("a".into()), Node::Text("DE89370400440532013000".into()), Node::Secret(Secret::new("abc".into())), Node::List(vec![Node::Int(1); 2]), Node::Null];
    for w in form::words::CORE.iter().chain(acme::WORDS) { form::words::laws(w, &args, &values).unwrap() }
}
/// A known limit: two cases that read one waiting answer are judged apart, so "every way is wrong" is seen only after the run.
#[test]
fn limit_two_cases_on_one_answer_are_judged_apart() {
    mod f { use form::form;
        #[form(by(m: String))] pub enum T { #[when(m == "a")] A { x: u32 }, #[allow(unused)] B { } }
        #[form(by(m: String))] pub enum U { #[when(m == "a")] C { }, D { y: u32 } }
        #[form] pub struct S { pub m: String, #[cases] pub t: T, #[cases] pub u: U } }
    let make = |m: Value| Draft::new(json!({"m": m}));
    assert!(["a", "b"].iter().all(|m| check::<f::S>(make(json!(m))).valid.is_none()));
    let r = check::<f::S>(make(Value::Null).expression("/m", "$x"));
    assert_eq!((codes(&r.notes), warned(&r.notes)), (vec![], vec![("/x", "required", "a"), ("/y", "required", "d")]));
}
#[test]
fn alias_visible_but_optional_and_must_or_may() {
    mod f { use form::form;
        #[form] #[derive(Debug, PartialEq)] pub struct S { #[ask(also("mail"))] pub email: String, pub on: bool, #[when(on)] pub note: Option<Option<String>>, #[cases] pub why: Why }
        #[form(by(on: bool))] #[derive(Debug, PartialEq)] pub enum Why { #[when(on)] Must { reason: String }, May { reason: Option<String> } } }
    let r = check::<f::S>(Draft::new(json!({"mail": "a", "email": "b"})));
    assert_eq!(codes(&r.notes), [("/mail", "given_twice")]);
    assert_eq!(take(check::<f::S>(Draft::new(json!({"mail": "a"})))), f::S { email: "a".into(), on: false, note: None, why: f::Why::May { reason: None } });
    let on = check::<f::S>(Draft::new(json!({"email": "a", "on": true})));
    assert_eq!(codes(&on.notes), [("/reason", "required")]);
    assert_eq!(take(check::<f::S>(Draft::new(json!({"email": "a", "on": true, "reason": "r"})))).note, Some(None)); // applies, and was left empty
    assert_eq!(take(check::<String>(Draft::new(json!("x")))), "x"); // a scalar as the whole input
}
