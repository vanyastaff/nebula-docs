#![allow(dead_code)]
//! Round 2: the three demanded repairs, the untried attack, and every other hit that was serious.
use app::{forms::{mixed::*, t1::*, t3::*, t4::*, t7::{Filter, Folder}, t10::*, output::*}, notify::Notify, rich::*};
use form::*;
use serde_json::{Value, json};
use std::{collections::BTreeMap, rc::Rc, sync::Arc, time::Instant as Clock};

fn codes<T>(r: &Report<T>) -> Vec<(&str, &str)> { r.notes.iter().filter(|n| n.error).map(|n| (n.at.as_str(), n.code.as_str())).collect() }
fn own(v: &Value) -> Ref { Ref::Own(Arc::new(parse(v, &Known::default()).unwrap())) }
fn doc(items: Value) -> Value { json!({"form_version": 3, "root": {"is": "record", "name": "f", "items": items}}) }
fn take<T: Form>(r: Report<T>) -> T { r.valid.unwrap_or_else(|| panic!("{:?}", r.notes)).ready().unwrap().take().unwrap() }
const ALL: [&Shape; 12] = [RequestInput::SHAPE, Auth::SHAPE, Chat::SHAPE, Pool::SHAPE, Filter::SHAPE, Folder::SHAPE, Payout::SHAPE, PayoutEdit::SHAPE, Notify::SHAPE, Search::SHAPE, Append::SHAPE, Invoice::SHAPE];

// ---------- repair 1: arms are places of the lock and of `fits` ----------
#[test]
fn every_form_fits_itself() { for s in ALL { for aim in [Aim::Stored, Aim::Output] { assert_eq!(fits(aim, s, s), [], "{}", s.title()); } assert!(covers_now(s.title(), &release(1, s), s).is_ok(), "{}", s.title()); assert_eq!(lint(s), [""; 0], "{}", s.title()); } }
mod model { // the same form with another model in the rule, another default, and a limit in one arm
    use form::form;
    #[form(name = "O", by(model: String))] #[derive(Debug)] pub enum T1 { #[when(model == "o3")] Thinking { #[ask(default = 25)] port: u32 }, Plain { #[ask(range = 0..=2)] heat: u32 } }
    #[form(name = "O", by(model: String))] #[derive(Debug)] pub enum T2 { #[when(model == "o4")] Thinking { #[ask(default = 25)] port: u32 }, Plain { #[ask(range = 0..=2)] heat: u32 } }
    #[form(name = "O", by(model: String))] #[derive(Debug)] pub enum T3 { #[when(model == "o4")] #[was(when(model == "o3"))] Thinking { #[ask(default = 2525)] port: u32 }, #[was(when(otherwise))] Plain { #[ask(range = 0..=2)] heat: u32 } }
    #[form(name = "M")] #[derive(Debug)] pub struct M1 { pub model: String, #[cases] pub t: T1 }
    #[form(name = "M")] #[derive(Debug)] pub struct M2 { pub model: String, #[cases] pub t: T2 }
    #[form(name = "M")] #[derive(Debug)] pub struct M3 { pub model: String, #[cases] pub t: T3 }
}
#[test]
fn o3_to_o4_does_not_pass_in_silence() {
    let old = release(1, model::M1::SHAPE);
    let e = covers_now("m@1", &old, model::M2::SHAPE).unwrap_err();
    assert!(e.contains("/?t/thinking chosen when Eq(\"model\", \"o3\")") && e.contains("#[was(when(..))]"), "{e}");
    assert!(covers_now("m@1", &old, model::M3::SHAPE).is_ok());
    assert!(!fits(Aim::Stored, model::M1::SHAPE, model::M2::SHAPE).is_empty());
    // the author has looked; now the document says it too: this one changes its arm, and its value goes aside instead of to the code
    let up = |d: Value| upgrade_from(&[old.clone()], &Ref::Const(model::M3::SHAPE), Draft::new(d)).unwrap();
    let (d, ch) = up(json!({"model": "o3", "port": 7}));
    assert!(ch.contains(&Change::OtherArm { at: "/t".into(), was: Some("thinking".into()), now: vec!["plain".into()] }), "{ch:?}");
    assert_eq!(check::<model::M3>(d).aside, ["/port"]);
    assert!(!up(json!({"model": "x", "heat": 1})).1.iter().any(|c| matches!(c, Change::OtherArm { .. })));
}
#[test]
fn port_25_to_2525_keeps_25_in_old_documents() {
    let old = release(1, model::M1::SHAPE);
    #[form(name = "M")] struct M4 { model: String, #[cases] t: T4 }
    #[form(name = "O", by(model: String))] enum T4 { #[when(model == "o3")] Thinking { #[ask(default = 2525)] port: u32 }, Plain { #[ask(range = 0..=2)] heat: u32 } }
    covers_now("m@1", &old, M4::SHAPE).unwrap(); // rustc needs no mark: the lock has the default of each arm
    let (d, ch) = upgrade_from(&[old], &Ref::Const(M4::SHAPE), Draft::new(json!({"model": "o3"}))).unwrap();
    assert_eq!((d.data, ch), (json!({"model": "o3", "port": 25}), vec![Change::OldDefault { at: "/port".into() }]));
    assert!(fits(Aim::Stored, model::M1::SHAPE, M4::SHAPE).iter().any(|g| matches!(g, Gap::Means { at, .. } if at.ends_with("/port"))));
}
#[test]
fn a_limit_or_a_rule_that_is_new_in_a_release() {
    #[form(name = "R")] struct A { a: Option<String>, b: Option<String>, n: u32 }
    #[form(name = "R", at_least_one(a, b))] struct B { a: Option<String>, b: Option<String>, n: u32 }
    #[form(name = "R", at_least_one(a, b), beyond(ask))] struct C { a: Option<String>, b: Option<String>, n: u32 }
    #[form(name = "R")] struct D { a: Option<String>, b: Option<String>, #[ask(literal)] n: u32 }
    let old = release(1, A::SHAPE);
    assert!(covers_now("r@1", &old, B::SHAPE).unwrap_err().contains("at_least_one"));
    assert!(covers_now("r@1", &old, C::SHAPE).is_ok());
    assert!(covers_now("r@1", &old, D::SHAPE).unwrap_err().contains("takes no expression now"));
}
/// Found by the law in `fz.rs` ("no complaint = every old document stays valid and keeps its arms"), not by an attacker.
#[test]
fn left_out_meant_nothing_and_a_record_that_may_be_left_out() {
    #[form(name = "R")] struct A { on: Option<bool>, r: Option<In> }
    #[form(name = "R")] struct B { on: bool, r: Option<In> }
    #[form(name = "R")] struct C { on: Option<bool>, r: In }
    #[form(name = "In")] struct In { x: u32 }
    let old = release(1, A::SHAPE);
    assert!(covers_now("r@1", &old, B::SHAPE).unwrap_err().contains("left out it meant nothing"));
    assert!(covers_now("r@1", &old, C::SHAPE).unwrap_err().contains("may be absent"));
    #[form(name = "R")] struct D { r: D1 } #[form(name = "R")] struct E { r: E1 }
    #[form(name = "In")] struct D1 { #[ask(default = 3)] x: u32 } #[form(name = "In")] struct E1 { x: u32 }
    let old = release(1, D::SHAPE); covers_now("r@1", &old, E::SHAPE).unwrap();
    assert_eq!(upgrade_from(&[old], &Ref::Const(E::SHAPE), Draft::new(json!({}))).unwrap().0.data, json!({"r": {"x": 3}}));
}
#[test]
fn a_release_that_was_withdrawn() {
    let d = Draft { form: Some("0123456789abcdef".into()), ..Draft::at(3, json!({})) }; // number 3 was reused, the content was not
    let e = upgrade::<Notify>(d).unwrap_err();
    assert!(e.contains("Was that release withdrawn"), "{e}");
}

// ---------- repair 2: a type is known by its table, never by its name ----------
mod p { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub note: Option<String>, pub inner: Option<super::q::Line> } }
mod q { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub key: Secret } }
mod r { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub note: Option<String>, pub inner: Option<super::s::Line> } }
mod s { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub key: u32 } }
mod t { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub note: Option<String>, pub inner: Option<super::u::Line> } }
mod u { use form::*; #[form(name = "Line")] #[derive(Debug)] pub struct Line { pub key: String } }
#[test]
fn two_types_with_one_name() {
    assert_eq!(fits(Aim::Stored, r::Line::SHAPE, t::Line::SHAPE), [Gap::No { at: "/inner/key".into(), why: "int is not text".into() }]);
    #[form] #[derive(Debug)] struct W { l: p::Line }
    for d in [json!({"l": "hunter2"}), json!({"l": {"inner": "hunter2"}}), json!({"l": {}, "secrte": "hunter2"}), json!({"l": {"inner": ["hunter2"]}})] { let r = check::<W>(Draft::new(d)); assert!(!format!("{r:?}").contains("hunter2") && !r.draft.data.to_string().contains("hunter2")) }
    let d = describe(p::Line::SHAPE);
    assert_eq!((&d["root"]["name"], &d["root"]["items"][1]["type"]["name"]), (&json!("Line-2"), &json!("Line")));
    let (s, _) = json_schema(r::Line::SHAPE, &BTreeMap::new());
    assert!(s.to_string().contains("integer"), "{s}");
}

// ---------- repair 3: one lint; what cannot be told is refused; units; fractions ----------
#[test]
fn the_same_lint_reads_forms_of_people() {
    let text = |k: &str, more: Value| { let mut o = json!({"ask": k, "type": {"is": "text"}, "absent": "null"}); for (a, b) in more.as_object().unwrap() { o[a] = b.clone() } o };
    let pick = json!({"ask": "p", "type": {"is": "choice", "name": "p", "wire": "name", "arms": [{"arm": "a"}, {"arm": "b"}]}});
    let case = |when: Value| json!({"cases": "c", "name": "c", "reads": {"p": "choice"}, "arms": [{"arm": "x", "when": when, "items": [text("n", json!({}))]}, {"arm": "y"}]});
    let num = |more: Value| { let mut o = json!({"ask": "i", "type": {"is": "int", "bounds": ["0", "100"]}, "absent": "null"}); for (a, b) in more.as_object().unwrap() { o[a] = b.clone() } o };
    let bad: Vec<(Value, &str)> = vec![
        (json!([pick, case(json!({"eq": ["q", {"arm": "a"}]}))]), "`q`"),
        (json!([pick, case(json!({"eq": ["p", {"arm": "zz"}]}))]), "zz"),
        (json!([text("a", json!({})), text("a", json!({}))]), "a"),
        (json!([num(json!({"absent": {"is": 500}, "limits": {"range": [0, 10]}}))]), "default"),
        (json!([text("a", json!({"limits": {"pattern": "(["}}))]), "pattern"),
        (json!([text("a", json!({"absent": {"value": 5}}))]), "absent"),
        (json!([text("a", json!({"limits": {"range": [0, 5]}}))]), "range"),
        (json!([text("a", json!({"colour": "red"}))]), "colour"),
        (json!([pick, case(json!({"near": ["p", 3]}))]), "near"),
        (json!([text("a", json!({"limits": {"length": ["x"]}}))]), "length"),
        (json!([pick, {"cases": "c", "name": "c", "reads": {"p": "choice"}, "arms": [{"arm": "x", "items": [text("n", json!({}))]}, {"arm": "y"}]}]), "x"),
        (json!([text("a", json!({"limits": {"length": [9, 3]}}))]), "length"),
    ];
    for (items, word) in bad { let l = lint(&parse(&doc(items.clone()), &Known::default()).unwrap()); println!("{l:?}"); assert!(!l.is_empty() && l.iter().any(|e| e.contains(word)), "{word}: {l:?} {items}") }
    assert_eq!(lint(&parse(&doc(json!([pick, case(json!({"eq": ["p", {"arm": "a"}]})), num(json!({"absent": {"is": 5}, "limits": {"range": [0, 10]}}))])), &Known::default()).unwrap()), [""; 0]);
}
#[test]
fn what_cannot_be_told_is_refused() {
    // `ordered` over two texts: rustc refuses it (mistakes/ordered_on_texts.rs), the lint refuses it, and if somebody checks all the same, it is no pass
    let f = own(&json!({"form_version": 3, "root": {"is": "record", "name": "f", "limits": {"ordered": ["a", "b"]}, "items": [{"ask": "a", "type": {"is": "text"}}, {"ask": "b", "type": {"is": "text"}}]}}));
    assert!(!lint(&f).is_empty());
    assert_eq!(codes(&check_shape(f, Draft::new(json!({"a": "9", "b": "10"})))), [("", "cannot_tell")]);
}
#[test]
fn fractions_are_limits() {
    let inv = |tax: Value, net: &str, gross: &str| check::<Invoice>(Draft::new(json!({"from": "2026-12-01", "net": net, "gross": gross, "tax": tax})));
    assert_eq!(codes(&inv(json!(0.7), "1", "2")), [("/tax", "range")]);
    assert!(inv(json!(0.5), "1", "2").valid.is_some());
    assert_eq!(take(check::<Invoice>(Draft::new(json!({"from": "2026-12-01", "net": "1", "gross": "2"})))).tax, 0.19);
    assert_eq!(codes(&inv(json!(0.1), "0.1", "0.001")), [("", "ordered"), ("/gross", "range")]);
    let f = own(&doc(json!([{"ask": "t", "type": {"is": "float"}, "limits": {"range": [0.5, 2.5]}}]))); // a limit in a form of a person
    assert_eq!(codes(&check_shape(f.clone(), Draft::new(json!({"t": 2.6})))), [("/t", "range")]);
    assert!(check_shape(f, Draft::new(json!({"t": 2.5}))).valid.is_some());
}

// ---------- the untried attack ----------
fn five() -> Value {
    let mut items = vec![json!({"ask": "seat", "type": {"is": "int", "bounds": ["0", "99"]}})];
    for i in 0..5 { items.push(json!({"cases": format!("c{i}"), "name": format!("c{i}"), "reads": {"seat": "int"}, "arms": [
        {"arm": "far", "when": {"near": ["seat", i]}, "items": [{"ask": format!("key{i}"), "type": {"is": "secret"}}, {"ask": format!("same{i}"), "type": {"is": "int", "bounds": ["0", "9"]}}]},
        {"arm": "low", "when": {"lt": ["seat", 10]}, "items": [{"ask": format!("note{i}"), "type": {"is": "text"}}, {"ask": format!("same{i}"), "type": {"is": "int", "bounds": ["0", "9"]}}]},
        {"arm": "else", "items": [{"ask": format!("url{i}"), "type": {"is": "text"}}]}]})) }
    doc(json!(items))
}
#[test]
fn an_old_server_and_an_old_editor_meet_a_new_operator_in_five_first_arms() {
    let f = own(&five());
    let mut d = json!({"seat": 50});
    for i in 0..5 { d[format!("key{i}")] = json!("hunter2"); d[format!("same{i}")] = json!(77); d[format!("note{i}")] = json!("n"); d[format!("url{i}")] = json!("u"); }
    let r = check_shape(f.clone(), Draft::new(d.clone()));
    // the server does not guess: one error for each choice, at the choice, and nothing is activated
    assert_eq!(codes(&r), [("/c0", "unknown_rule"), ("/c1", "unknown_rule"), ("/c2", "unknown_rule"), ("/c3", "unknown_rule"), ("/c4", "unknown_rule")]);
    // the second arm is ruled out for certain (50 is not below 10); the first cannot be, so the last is not certain either
    assert_eq!(r.cases["/c0"], ["far", "else"]);
    assert_eq!(r.aside, ["/note0", "/note1", "/note2", "/note3", "/note4"]);
    // what would be wrong in the arm nobody can judge is a warning that names the arm
    assert!(r.notes.iter().any(|n| n.at == "/same0" && n.arm.as_deref() == Some("far") && !n.error));
    // the five keys are sealed, although nobody knows whether they apply; the answers can be saved and come back
    assert_eq!(r.secrets.len(), 5);
    assert!(!r.draft.data.to_string().contains("hunter2"));
    let mut v = Vault::default(); v.keep(r.secrets); let mut env = Env::new(); env.vault = &v;
    let again = check_shape_with(f, r.draft.clone(), &env);
    assert_eq!((again.secrets.len(), again.draft.data), (0, r.draft.data.clone()));
    // the document goes back out as it came in, the new operator included
    assert_eq!(describe(&parse(&five(), &Known::default()).unwrap())["root"]["items"][1]["arms"][0]["when"], json!({"near": ["seat", 0]}));
    // the lint says it before anybody answers
    assert_eq!(lint(&parse(&five(), &Known::default()).unwrap()).iter().filter(|l| l.contains("near")).count(), 5);
    // an old editor on a new server judges nothing itself: the server's report has the arms that can hold. This is that report where the operator is known.
    let known = own(&serde_json::from_str(&five().to_string().replace("\"near\"", "\"gt\"")).unwrap());
    assert_eq!(check_shape(known, Draft::new(json!({"seat": 50}))).cases, (0..5).map(|i| (format!("/c{i}"), vec!["far".to_owned()])).collect());
}
#[test]
fn five_choices_inside_each_other_with_a_new_operator() {
    let mut inner = json!([{"ask": "x", "type": {"is": "text"}, "absent": "null"}]);
    for i in 0..5 { inner = json!([{"cases": format!("c{i}"), "name": format!("c{i}"), "arms": [{"arm": "a", "when": {"near": [1]}, "items": inner.clone()}, {"arm": "b", "items": inner}]}]) }
    let r = check_shape(own(&doc(inner)), Draft::new(json!({"x": 5})));
    assert_eq!(codes(&r).iter().filter(|c| c.1 != "unknown_rule").collect::<Vec<_>>(), [&("/x", "wrong_kind")]); // a text on every way, so 5 is wrong now, whatever the rules mean
    assert!(r.valid.is_none());
}

// ---------- work, keys ----------
#[test]
fn nested_choices_whose_modes_are_computed_cost_what_they_weigh() {
    for n in [6, 14, 28] {
        let mut v = json!([]); for _ in 0..n { v = json!([{"mode": null, "value": {"of": v}}]) }
        let Value::Array(mut a) = v else { panic!() };
        let mut d = Draft::new(a.remove(0)); for i in 0..n { d = d.expression(&format!("{}/mode", "/value/of/0".repeat(i)), "$x") }
        let t = Clock::now(); let r = check::<Filter>(d); println!("nested {n}: {:?} {:?}", t.elapsed(), codes(&r));
        assert!(t.elapsed().as_millis() < 400);
    }
    let mut env = Env::new(); env.limits.visits = 50;
    let r = check_with::<RequestInput>(Draft::new(json!({"path": "/", "query": vec![json!({"name": "a", "value": "hunter2"}); 60]})), &env);
    assert_eq!(codes(&r), [("", "too_much_work")]);
    assert!(!r.draft.data.to_string().contains("hunter2")); // nobody read it to the end, so all of it is sealed
}
#[test]
fn a_key_given_twice_is_refused() {
    assert!(read_json(r#"{"a": 1, "b": {"x": 1, "x": 2}}"#).unwrap_err().contains("`x` is given twice"));
    assert!(serde_json::from_str::<Draft>(r#"{"data": {"a": 1, "a": 2}}"#).is_err());
}

// ---------- secrets ----------
#[form("web.hooks")] #[derive(Debug)] struct Hooks { rows: Vec<Hook>, #[ask(default = Login::None)] login: Login }
#[form] #[derive(Debug)] struct Hook { url: String, token: Secret }
#[form] #[derive(Debug)] enum Login { None, Token { value: Secret }, Basic { user: String, value: Secret } }
fn hooks() -> (Draft, Vault) {
    let r = check::<Hooks>(Draft::new(json!({"rows": [{"url": "bank", "token": "BANK"}, {"url": "blog", "token": "BLOG"}], "login": {"mode": "token", "value": {"value": "LOGIN"}}})));
    let mut v = Vault::default(); v.keep(r.secrets); (r.draft, v)
}
fn with(v: &Vault, d: Draft) -> Report<Hooks> { let mut e = Env::new(); e.vault = v; check_with(d, &e) }
#[test]
fn a_secret_goes_with_its_row_and_nowhere_else() {
    let (d, v) = hooks();
    let rows = |d: &Draft| d.data["rows"].as_array().unwrap().clone();
    // the first row is deleted: the blog keeps the key of the blog
    let mut e = d.clone(); e.data["rows"] = json!([rows(&d)[1]]);
    let h = take(with(&v, e.clone())); assert_eq!((h.rows[0].url.as_str(), h.rows[0].token.reveal()), ("blog", "BLOG"));
    // the rows change places
    let mut e2 = d.clone(); e2.data["rows"] = json!([rows(&d)[1], rows(&d)[0]]);
    assert_eq!(take(with(&v, e2)).rows[1].token.reveal(), "BANK");
    // the id is copied: into a second row, into the login, into a text, into another thing
    let id = |i: usize| d.data["rows"][i]["token"].clone();
    let mut c = d.clone(); c.data["rows"][1]["token"] = id(0); assert_eq!(codes(&with(&v, c)), [("/rows/1/token", "secret_twice")]);
    let mut c = d.clone(); c.data["rows"] = json!([]); c.data["login"]["value"]["value"] = id(0); assert_eq!(codes(&with(&v, c)), [("/login/value/value", "secret_elsewhere")]);
    let mut c = d.clone(); c.data["rows"][0]["url"] = id(0); assert_eq!(codes(&with(&v, c))[0], ("/rows/0/url", "wrong_kind"));
    assert_eq!(codes(&with(&Vault::default(), d.clone())).iter().map(|c| c.1).collect::<Vec<_>>(), ["secret_unknown"; 3]);
    // the asked arm changes: the token of one way to log in is no password of another
    let mut c = d.clone(); c.data["login"]["mode"] = json!("basic"); c.data["login"]["value"]["user"] = json!("ann");
    assert_eq!(codes(&with(&v, c)), [("/login/value/value", "secret_elsewhere")]);
    // two versions of the document share one vault, and what nobody names goes away
    let mut v = v; v.sweep(&[&d.data, &e.data]); assert_eq!(v.len(), 3); v.sweep(&[&e.data]); assert_eq!(v.len(), 2);
}
#[test]
fn a_password_beside_an_arm_without_fields_is_sealed() {
    for d in [json!({"rows": [], "login": {"mode": "none", "value": {"value": "hunter2"}}}), json!({"rows": [], "login": {"mode": "none", "password": "hunter2"}}), json!({"rows": [], "login": "hunter2"})] {
        let r = check::<Hooks>(Draft::new(d.clone()));
        assert!(!r.draft.data.to_string().contains("hunter2") && !format!("{:?}", r.notes).contains("hunter2"), "{d} -> {}", r.draft.data);
    }
}
#[test]
fn a_stale_value_of_an_asked_arm_is_set_aside() { // S14: switching the way to log in keeps what was typed
    let r = check::<Hooks>(Draft::new(json!({"rows": [], "login": {"mode": "none", "value": {"user": "ann", "value": "hunter2"}}})));
    println!("{:?} {:?} {}", r.notes, r.aside, r.draft.data);
    assert!(matches!(take(r).login, Login::None));
}
#[test]
fn a_secret_whose_field_moves_in_an_upgrade() {
    #[form(name = "H")] struct A { key: Secret }
    #[form(name = "H")] struct B { deep: In }
    #[form(name = "In")] struct In { #[was("/key")] token: Secret }
    let r = check::<A>(Draft::new(json!({"key": "K"}))); let mut v = Vault::default(); v.keep(r.secrets);
    let (d, ch) = upgrade_from(&[release(1, A::SHAPE)], &Ref::Const(B::SHAPE), r.draft).unwrap();
    let go = |v: &Vault, d: Draft| { let mut e = Env::new(); e.vault = v; check_with::<B>(d, &e) };
    assert_eq!(codes(&go(&v, d.clone())), [("/deep/token", "secret_elsewhere")]);
    v.moved(&ch); assert_eq!(take(go(&v, d)).deep.token.reveal(), "K");
}

// ---------- the ratchet ----------
#[test]
fn an_old_error_warns_and_a_new_one_stops() {
    let shape = || Ref::Const(RequestInput::SHAPE);
    let before = Draft::new(json!({"path": "/", "max_attempts": 40, "headers": [{"name": "a", "value": "1"}, {"name": "", "value": 5}]}));
    let mut after = before.clone(); after.data["headers"].as_array_mut().unwrap().remove(0); after.data["query"] = json!([{"name": 1, "value": "x"}]);
    let r = check_edit(shape(), &before, after.clone(), &Env::new());
    assert_eq!(r.notes.iter().map(|n| (n.at.as_str(), n.error)).collect::<Vec<_>>(), [("/query/0/name", true), ("/headers/0/name", false), ("/headers/0/value", false), ("/max_attempts", false)]);
    assert!(r.valid.is_none() && check::<RequestInput>(after).notes.iter().all(|n| n.error)); // activation refuses all three
    // the value is untouched, and yet the mistake is new: another answer made its place required. It stays an error (r1 hid it).
    let b = Draft::new(json!({"db": null, "sql": "s", "strict": false, "receivers": [{"id": "1", "channel": "bank", "iban": "GB82 WEST 1234 5698 7654 32"}]})).using("/db", "m", "postgres.database");
    let mut a = b.clone(); a.data["strict"] = json!(true);
    assert_eq!(codes(&check_edit(Ref::Const(Payout::SHAPE), &b, a, &Env::new())), [("/receivers/0/iban", "acme.iban@1")]);
}

// ---------- forms that people make have a past too ----------
#[test]
fn a_form_of_a_person_changes() {
    let form = |arm: Value, default: u32, extra: Value| doc(json!([{"ask": "decision", "type": {"is": "choice", "name": "d", "wire": "name", "arms": [{"arm": "approve"}, arm]}}, {"ask": "days", "type": {"is": "int", "bounds": ["0", "1000"]}, "absent": {"is": default}}, extra]));
    let note = json!({"ask": "note", "type": {"is": "text"}, "absent": "null"});
    let v1 = parse(&form(json!({"arm": "decline"}), 5, note.clone()), &Known::default()).unwrap();
    let past = release(1, &v1);
    let renamed = parse(&form(json!({"arm": "reject"}), 500, note.clone()), &Known::default()).unwrap();
    assert!(covers_now("approval@1", &past, &renamed).unwrap_err().contains("/decision/decline, and nothing here reads it"));
    let marked = own(&form(json!({"arm": "reject", "was": ["decline"]}), 500, note));
    covers_now("approval@1", &past, &marked).unwrap();
    let (d, ch) = upgrade_from(&[past.clone()], &marked, Draft { form: Some(past.id.to_string()), ..Draft::new(json!({"decision": "decline"})) }).unwrap();
    assert_eq!((d.data, ch), (json!({"decision": "reject", "days": 5}), vec![Change::Mapped { at: "/decision".into() }, Change::OldDefault { at: "/days".into() }]));
}

// ---------- T6, S9, T14 ----------
#[test]
fn options_through_a_connection_chosen_in_the_same_form() {
    let api: Rc<Api> = Rc::default();
    let open = |of: &str, id: &str| (of == "google" && id == "work").then(|| api.clone() as Rc<dyn std::any::Any>);
    let cx = Cx { open: &open };
    let f = Ref::Const(Append::SHAPE);
    let ask = |d: &Draft, at: &str, page: Page| load(&f, d, at, SOURCES, &cx, &Page { limit: page.limit.max(1), ..page }, &Env::new()).unwrap();
    let d = Draft::new(json!({}));
    assert!(matches!(ask(&d, "/spreadsheet", Page::default()), Answer::First { missing, .. } if missing == ["login"]));
    let d = Draft::new(json!({"login": null})).using("/login", "work", "google");
    let Answer::Options { rows, next, .. } = ask(&d, "/spreadsheet", Page { search: "Budget".into(), ..Page::default() }) else { panic!() };
    assert_eq!((rows[0].label.as_str(), next.as_deref()), ("Budget 2026", Some("1")));
    let Answer::Options { rows, next, .. } = ask(&d, "/spreadsheet", Page { search: "Budget".into(), after: next, ..Page::default() }) else { panic!() };
    assert_eq!((rows[0].label.as_str(), next), ("Budget 2027", None));
    let Answer::Options { rows, .. } = ask(&d, "/spreadsheet", Page { label_of: Some(json!("s3")), ..Page::default() }) else { panic!() };
    assert_eq!(rows[0].label, "Guests"); // the label of a stored value
    let w = d.clone().expression("/spreadsheet", "$input.sheet"); let mut w = w; w.data["spreadsheet"] = Value::Null;
    assert!(matches!(ask(&w, "/tab", Page::default()), Answer::First { computed, missing } if computed == ["sheet"] && missing.is_empty()));
    let mut d = d; d.data["spreadsheet"] = json!("s1");
    let Answer::Options { rows, .. } = ask(&d, "/tab", Page { limit: 9, ..Page::default() }) else { panic!() };
    assert_eq!(rows.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["January", "February"]);
    api.down.set(true); assert!(matches!(ask(&d, "/tab", Page::default()), Answer::Down(_))); api.down.set(false);
    // S9: the columns, with a trace of what was seen
    d.data["tab"] = json!("t1");
    assert_eq!(codes(&check::<Append>({ let mut d = d.clone(); d.data["row"] = json!({"who": "a"}); d })), [("/row", "not_loaded")]);
    let Answer::Fields { seen } = ask(&d, "/row", Page::default()) else { panic!() };
    d.seen.insert("/row".into(), seen.clone()); d.data["row"] = json!({"who": "Ann", "sum": 5.5, "day": "2026-02-30"});
    assert_eq!(codes(&check::<Append>(d.clone())), [("/row/day", "date")]);
    d.data["row"]["day"] = json!("2026-02-28");
    let calls = api.calls.get(); let a = take(check::<Append>(d.clone())); assert_eq!((a.row.of["who"].clone(), api.calls.get()), (json!("Ann"), calls)); // the check asks nobody
    api.renamed.set(true); let Answer::Fields { seen: today } = ask(&d, "/row", Page::default()) else { panic!() };
    let g = since_seen(&d, "/row", &today, &Known::default()).unwrap();
    assert!(g.iter().any(|g| matches!(g, Gap::No { at, .. } if at == "/sum")) && since_seen(&d, "/row", &seen, &Known::default()).unwrap().is_empty(), "{g:?}");
}
#[test]
fn an_output_with_an_open_part() {
    #[form(output, open)] struct Got { id: String, lines: Vec<Contact>, #[rest] rest: JsonMap<String, Value> }
    let g = Got { id: "1".into(), lines: vec![], rest: [("x_trace".to_owned(), json!(7))].into_iter().collect() };
    assert_eq!(Give::give(&g), json!({"id": "1", "lines": [], "x_trace": 7}));
    let s = Ref::Const(Got::SHAPE);
    assert!(matches!(reach(&s, "/lines/0/age"), Reach::Known(k) if matches!(*k, Shape::Int { .. })));
    assert!(matches!(reach(&s, "/x_trace"), Reach::Open)); // nobody promised it: the run will tell
    assert!(matches!(reach(&s, "/lines/0/nmae"), Reach::Nowhere(w) if w.contains("id, name, age")));
}

#[test]
fn a_changed_output_names_the_nodes_that_break() {
    #[form(output)] struct V1 { id: String, total: u32, who: Contact } #[form(output)] struct V2 { id: String, total: String, who: Who } #[form(output)] struct Who { id: String, full_name: String }
    let text = || Ref::Const(<String as Form>::SHAPE); let int = || Ref::Const(<u32 as Form>::SHAPE);
    let b = broken_by(&Ref::Const(V1::SHAPE), &Ref::Const(V2::SHAPE), &[("mail", "/who/name", text()), ("sum", "/total", int()), ("log", "/id", text()), ("odd", "/total", text())]);
    assert_eq!(b.iter().map(|b| b.0.as_str()).collect::<Vec<_>>(), ["mail", "sum"], "{b:?}"); // "odd" was wrong before and is right now
}
#[test]
fn wide_forms_cost_what_they_weigh() {
    let go = |n: usize| { let d = Draft::new(json!({"path": "/", "headers": (0..n).map(|i| json!({"name": i.to_string(), "value": 5})).collect::<Vec<_>>()})); let t = Clock::now(); let r = check::<RequestInput>(d); println!("rows {n}: {:?}, {} findings", t.elapsed(), r.notes.len()); t.elapsed().as_micros() };
    let (a, b) = (go(1500), go(6000)); assert!(b < a * 12, "{a} {b}"); // four times the rows
}

// ---------- dates, moments, money, files, patch, flat, languages ----------
#[test]
fn an_order_that_is_real() {
    let base = json!({"from": "2026-12-01", "net": "9.99", "gross": "10.00"});
    let go = |more: Value| { let mut d = base.clone(); for (k, v) in more.as_object().unwrap() { d[k] = v.clone() } check::<Invoice>(Draft::new(d)) };
    assert!(go(json!({"until": "2026-12-31"})).valid.is_some()); // as texts "9.99" > "10.00"
    assert_eq!(codes(&go(json!({"until": "2026-11-30"}))), [("", "ordered")]);
    assert_eq!(codes(&go(json!({"until": "2026-02-30", "send_at": "2026-12-24T18:00", "net": "12,5"}))), [("/net", "decimal"), ("/send_at", "instant"), ("/until", "date")]);
    assert!(Instant::parse("2026-12-24T18:00:00+01:00").unwrap().rank() == Instant::parse("2026-12-24T17:00:00Z").unwrap().rank());
}
#[test]
fn a_file_is_judged_by_its_content() {
    let go = |scan: Value| check::<Invoice>(Draft::new(json!({"from": "2026-12-01", "net": "1", "gross": "2", "scan": scan})));
    let inline = |name: &str, bytes: &[u8]| Form_::give(&form::File::inline(name, bytes.to_vec()));
    use form::Give as Form_;
    assert_eq!(take(go(inline("a.pdf", b"%PDF-1.7 x"))).scan.unwrap().name(), "a.pdf");
    assert_eq!(codes(&go(inline("a.pdf", b"MZ\x90\0 a program"))), [("/scan", "accept")]); // the name says pdf, the bytes do not
    assert_eq!(codes(&go(inline("a.pdf", b""))), [("/scan", "accept"), ("/scan", "size")]);
    assert_eq!(codes(&go(json!({"file": "f9"}))), [("/scan", "wrong_file")]);
    // a link is right as it is; who fetches it owes the limits
    let r = go(json!("https://x/a.pdf")); let v = r.valid.unwrap(); assert_eq!(v.later(), [("/scan".to_owned(), "accept".to_owned()), ("/scan".to_owned(), "size".to_owned())]);
    let f = v.ready().unwrap().take().unwrap().scan.unwrap();
    assert_eq!(f.url(), Some("https://x/a.pdf"));
    assert!(f.clone().fetched(b"%PDF-1.7 x".to_vec()).is_ok()); assert_eq!(f.fetched(b"MZ\x90\0".to_vec()).unwrap_err()[0].code, "accept".into());
}
#[test]
fn a_rule_under_flat_and_an_update_form() {
    #[form(ordered(lo, hi))] #[derive(Debug)] struct Span { lo: u32, hi: u32 }
    #[form] #[derive(Debug)] struct Outer { name: String, #[flat] span: Span }
    assert_eq!(codes(&check::<Outer>(Draft::new(json!({"name": "a", "lo": 5, "hi": 1})))), [("", "ordered")]); // r1 lost it
    let r = check::<PayoutEdit>(Draft::new(json!({"limit": {"mode": "clear"}, "sql": {"mode": "set", "value": "select 2"}})));
    let e = take(r);
    assert!(matches!((&e.limit, &e.sql, &e.strict), (Patch::Clear, Patch::Set(s), Patch::Keep) if s == "select 2"));
}
#[test]
fn labels_and_messages_in_two_languages() {
    let ru: BTreeMap<String, String> = [("/receivers/*/?target/mail/address", "Адрес"), ("/receivers/*/?target/checked/iban", "Счёт"), ("/sql", "Запрос")].map(|(a, b)| (a.into(), b.into())).into();
    let (en, ru) = (Talk::english(), Talk::russian(ru).with(acme::RU));
    let r = check::<Payout>(Draft::new(json!({"db": null, "strict": true, "receivers": [{"id": "1", "channel": "mail"}, {"id": "2", "channel": "bank", "iban": "GB00"}]})).using("/db", "m", "postgres.database"));
    assert_eq!(r.notes.iter().map(|n| ru.say(n)).collect::<Vec<_>>(), ["Адрес: Ответьте, пожалуйста.", "Счёт: Это не номер IBAN (DE).", "Запрос: Ответьте, пожалуйста."]);
    assert_eq!(en.say(&r.notes[0]), "Address: Please answer this.");
    let (missing, stale) = untranslated(Payout::SHAPE, &ru);
    assert!(missing.contains(&"/receivers/*/?target/hook/sign".to_owned()) && stale.is_empty(), "{missing:?} {stale:?}");
    // a label is no part of the form: the content keeps its name
    #[form(name = "L")] struct A { #[ask("One")] a: String } #[form(name = "L")] struct B { #[ask("Two")] a: String }
    assert_eq!(release(1, A::SHAPE).id, release(1, B::SHAPE).id);
}

#[test]
fn the_forms_of_the_newcomer() {
    use app::people::{cal::CreateEvent, smtp::*};
    let go = |end: &str| check::<CreateEvent>(Draft::new(json!({"login": null, "calendar": "c", "summary": "s", "when": {"mode": "timed", "value": {"at": {"start": "2026-12-24T18:00:00+01:00", "end": end}}}})).using("/login", "work", "google"));
    assert_eq!(codes(&go("2026-12-24T17:30:00+01:00")), [("/when/value/at", "ordered")]);
    assert!(go("2026-12-24T17:30:00Z").valid.is_some()); // later, although the text is smaller
    let port = |e: Value| match take(check::<Smtp>(Draft::new(e))).port { Port::Tls { port } | Port::StartTls { port } | Port::Plain { port } => port };
    assert_eq!((port(json!({"host": "h"})), port(json!({"host": "h", "encryption": "tls"})), port(json!({"host": "h", "encryption": "plain", "port": 2525}))), (587, 465, 2525));
}

/// A condition reads a field inside a neighbour record (round 1 could not).
#[test]
fn a_rule_reads_inside_a_neighbour() {
    #[form] #[derive(Debug)] struct Mail { format: Format, subject: String } #[form] #[derive(Debug, PartialEq)] enum Format { Plain, Html }
    #[form(by(f: Format))] #[derive(Debug)] enum Extra { #[when(f is Format::Html)] Html { css: String }, Plain }
    #[form] #[derive(Debug)] struct S { mail: Mail, #[cases(by(f = mail.format))] extra: Extra }
    let go = |f: &str| check::<S>(Draft::new(json!({"mail": {"format": f, "subject": "s"}})));
    assert_eq!((codes(&go("html")), go("plain").valid.is_some()), (vec![("/css", "required")], true));
    let r = check::<S>(Draft::new(json!({"mail": null})).expression("/mail", "$m"));
    assert_eq!(r.cases["/extra"], ["html", "plain"]);
}

// ---------- vectors for a client in another language ----------
/// `vectors.json`: forms, drafts and what the server says. `VECTORS=write` writes it; without it the file must be what the code says today.
#[test]
fn vectors() {
    let mut cases = vec![]; let mut forms = serde_json::Map::new();
    let drafts: Vec<(&Shape, Vec<Value>)> = vec![
        (RequestInput::SHAPE, vec![json!({}), json!({"path": "/"}), json!({"path": 1}), json!({"path": "/", "method": "GOT"}), json!({"path": "/", "method": null}), json!({"path": "/", "max_attempts": 0}), json!({"path": "/", "max_attempts": 10}), json!({"path": "/", "max_attempts": 3.0}), json!({"path": "/", "max_attempts": 3.5}), json!({"path": "/", "headers": [{"name": "a", "value": "1"}, {"name": "a", "value": "2"}]}), json!({"path": "/", "body": {"mode": "json", "value": {"json": null}}}), json!({"path": "/", "body": {"mode": "json"}}), json!({"path": "/", "body": "json"}), json!({"path": "/", "body": {"mode": "none", "value": {"json": 1}}}), json!({"path": "/", "body": {"mode": "xml"}}), json!({"path": "/", "colour": 1}), json!([]), json!(null)]),
        (Auth::SHAPE, vec![json!({"mode": "none"}), json!("none"), json!({"mode": "basic", "value": {"user": "u"}}), json!({"mode": "hmac", "value": {"key": "0123456789abcdef"}}), json!({"mode": "hmac", "value": {"key": "0123456789abcdef", "hash": "SHA512"}}), json!({"mode": "hmac", "value": {"key": "0123456789abcdef", "hash": "sha512"}}), json!({}), json!({"mode": "none", "x": 1}), json!({"mode": "bearer", "value": {"token": ""}})]),
        (Chat::SHAPE, ["o1", "o3", "o4-mini", "gpt"].iter().flat_map(|m| [json!({}), json!({"effort": "low"}), json!({"effort": "low", "budget": 5}), json!({"temperature": 3}), json!({"tools": [{"name": "a", "input": {}}, {"name": "a", "input": {}}]}), json!({"stop": ["a", "b", "c", "d", "e"]})].into_iter().map(|o| json!({"model": *m, "prompt": "p", "options": o})).collect::<Vec<_>>()).collect()),
        (Pool::SHAPE, vec![json!({}), json!({"min": 11}), json!({"min": 10}), json!({"max": 0}), json!({"max": 1001}), json!({"tls": {"mode": "off"}}), json!({"tls": {"mode": "verify"}}), json!({"tls": {"mode": "verify", "value": {"extra_roots": [1]}}}), json!({"wait_ms": -1}), json!({"min": 1, "max": null})]),
        (Filter::SHAPE, vec![json!({"mode": "all"}), json!({"mode": "not", "value": {"of": {"mode": "any", "value": {"of": []}}}}), json!({"mode": "not"}), json!({"mode": "all", "value": {"of": [{"mode": "is", "value": {"field": "a", "value": 1}}, {"mode": "is"}]}}), json!({"mode": "all", "value": {"of": {}}})]),
        (Invoice::SHAPE, [json!({}), json!({"from": "2026-13-01"}), json!({"from": "2026-02-28", "until": "2026-02-27"}), json!({"net": "1e3"}), json!({"net": "3.10", "gross": "3.1"}), json!({"tax": 0.5}), json!({"tax": 0.51}), json!({"scan": {"file": "x"}}), json!({"send_at": "2026-12-24T18:00:00Z"}), json!({"gross": "0.009"})].into_iter().map(|m| { let mut d = json!({"from": "2026-12-01", "net": "1", "gross": "2"}); for (k, v) in m.as_object().unwrap() { d[k] = v.clone() } d }).collect()),
        (Search::SHAPE, vec![json!({"text": "a"}), json!({"text": "a", "size": 101}), json!({"text": "a", "paging": {}})]),
        (UpdateEdit::SHAPE, vec![json!({}), json!({"a": null}), json!({"a": "x"}), json!({"a": 1})]),
    ];
    for (s, docs) in drafts { forms.insert(s.title().into(), describe(s)); for d in docs {
        let r = check_shape(Ref::Own(Arc::new(s.clone())), Draft::new(d.clone()));
        cases.push(json!({"form": s.title(), "data": d, "ok": r.valid.is_some(), "notes": r.notes.iter().map(|n| json!([n.at, n.code, n.args, n.error, n.arm])).collect::<Vec<_>>(), "aside": r.aside, "cases": r.cases, "secrets": r.secrets.iter().map(|s| &s.at).collect::<Vec<_>>()}));
    } }
    // the same with expressions, and the rows with a computed arm
    for (at, text) in [("/model", "$m"), ("/options/stop", "$s"), ("/options/temperature", "$t")] { let mut d = Draft::new(json!({"model": "gpt", "prompt": "p", "options": {"stop": [], "temperature": 1}})); *d.data.pointer_mut(at).unwrap() = Value::Null; let d = d.expression(at, text); let r = check::<Chat>(d.clone());
        cases.push(json!({"form": "Chat", "data": d.data, "sources": d.sources, "ok": r.valid.is_some(), "notes": r.notes.iter().map(|n| json!([n.at, n.code, n.args, n.error, n.arm])).collect::<Vec<_>>(), "aside": r.aside, "cases": r.cases, "waits": r.valid.map(|v| v.waits().to_vec())})) }
    println!("vectors: {}", cases.len()); assert!(cases.len() > 80);
    let text = serde_json::to_string_pretty(&json!({"forms": forms, "cases": cases})).unwrap() + "\n";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors.json");
    if std::env::var("VECTORS").as_deref() == Ok("write") { std::fs::write(path, &text).unwrap() }
    assert!(std::fs::read_to_string(path).unwrap() == text, "vectors.json is not what the code says");
}
#[form(name = "UpdateEdit")] struct UpdateEdit { a: Patch<String> }
