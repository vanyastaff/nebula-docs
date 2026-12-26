#![allow(dead_code)]
//! Releases, upgrade, compatibility, JSON Schema.
use app::{forms::{mixed::*, t1::*, t3::*, t4::*, t7::*}, notify::*};
use form::{Aim, Change, Draft, Form, Gap, Root, Shape, Source, check, fits, form, json_schema, lock_text, upgrade};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn v1() -> Draft {
    Draft::at(1, json!({"recipients": [{"email": "a@x", "name": "A"}, {"email": null}], "subject": null, "verify": null, "tries": 40, "speed": "quick", "token": "tok-secret", "colour": "red", "to": "ops", "extra": {"k": [null, "{{ x }}"]}}))
        .expression("/recipients/1/email", "$input.mail").expression("/subject", "$input.s").expression("/verify", "$input.tls").expression("/extra/k/0", "$e")
}
#[test]
fn s1_two_releases_at_once_with_expressions() {
    let (d, ch) = upgrade::<Notify>(v1()).unwrap();
    assert_eq!(d.release, 3);
    assert_eq!(d.data, json!({"recipients": [{"address": "a@x", "name": "A"}, {"address": null}], "mail": {"subject": null, "format": "plain"}, "tls": null, "attempts": 10, "speed": "fast", "token": "tok-secret", "channel": "ops", "sender": "robot", "wait": 30, "extra": {"k": [null, "{{ x }}"]}}));
    let paths: Vec<_> = d.sources.iter().map(Source::path).collect();
    assert_eq!(paths, ["/extra/k/0", "/mail/subject", "/recipients/1/address", "/tls"]);
    assert_eq!(serde_json::to_value(&d.sources[3]).unwrap(), json!({"kind": "expression", "path": "/tls", "text": "$input.tls", "then": [[true, {"mode": "verify"}], [false, {"mode": "off"}]]}));
    for c in [Change::Moved { from: "/subject".into(), to: "/mail/subject".into() }, Change::Mapped { at: "/tls".into() }, Change::Nearest { at: "/attempts".into() }, Change::Gone { at: "/colour".into() }, Change::Asks { at: "/to".into() }, Change::OldDefault { at: "/wait".into() }, Change::Set { at: "/sender".into() }] { assert!(ch.contains(&c), "{c:?} in {ch:?}") }
    assert!(!ch.iter().any(|c| matches!(c, Change::Left { .. })), "{ch:?}");
    // the check names the one thing left, and takes the secret out of the workflow
    let mut d = d;
    let r = check::<Notify>(d.clone());
    assert_eq!(r.notes.iter().map(|n| (n.at.as_str(), n.code.as_str())).collect::<Vec<_>>(), [("/to", "required")]);
    assert_eq!(r.secrets[0].at, "/token");
    d.data["to"] = json!(7);
    let v = check::<Notify>(d).valid.unwrap();
    let n = v.fill(&BTreeMap::from([("/extra/k/0".into(), json!(1)), ("/mail/subject".into(), json!("S")), ("/recipients/1/address".into(), json!("b@x")), ("/tls".into(), json!(true))])).valid.unwrap().ready().unwrap().take().unwrap();
    assert_eq!((n.tls, n.recipients[1].address.as_str(), n.attempts), (Tls::Verify { roots: vec![] }, "b@x", 10)); // `true` went through the table
}
#[test]
fn a_reused_name() {
    // `to` was a text and is `channel` now; `to` is a number now. In both old releases the text goes to `channel`.
    for n in [1, 2] {
        let mut d = v1(); d.release = n;
        if n == 2 { d = Draft::at(2, json!({"mail": {"subject": "s"}, "attempts": 3, "to": "ops"})) }
        let (d, ch) = upgrade::<Notify>(d).unwrap();
        assert_eq!((d.data["channel"].clone(), d.data.get("to")), (json!("ops"), None));
        assert!(ch.contains(&Change::Asks { at: "/to".into() }));
    }
    // a document of the new release is not touched
    let d = Draft::at(3, json!({"to": 5})); assert_eq!(upgrade::<Notify>(d.clone()).unwrap(), (d, vec![]));
    // a document of a newer build is refused and not guessed at
    assert!(upgrade::<Notify>(Draft::at(9, json!({}))).is_err());
}
#[test]
fn s3_absent_means_what_it_meant() {
    let (d, _) = upgrade::<Notify>(Draft::at(2, json!({"mail": {"subject": "s"}, "to": "x"}))).unwrap();
    assert_eq!((&d.data["attempts"], &d.data["wait"], &d.data["speed"], &d.data["tls"]), (&json!(3), &json!(30), &json!("fast"), &json!({"mode": "off"}))); // now they are 5, 60, slow, required
}
#[test]
fn what_no_release_knew_is_told() {
    let (d, ch) = upgrade::<Notify>(Draft::at(2, json!({"mail": {"subject": "s", "zip": 1}, "to": "x", "typo": 1, "tries": 5}))).unwrap();
    for at in ["/mail/zip", "/typo", "/tries"] { assert!(ch.contains(&Change::Left { at: at.into() }), "{at} {ch:?}") } // `tries` was gone in release 2
    assert_eq!(d.data["attempts"], json!(3));
}
#[test]
fn a_computed_group_is_named() {
    let mut d = Draft::at(2, json!({"mail": null, "to": "x"})); d = d.expression("/mail", "$whole");
    let (d, ch) = upgrade::<Notify>(d).unwrap();
    assert!(ch.contains(&Change::ComputedWhole { at: "/mail".into() }) && d.sources[0].path() == "/mail");
}
#[test]
fn a_type_that_holds_itself_moves_at_any_depth() {
    // the same rows, but `field` is `column` now
    mod now { use form::form; #[form(name = "Filter")] pub enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, #[was("is")] Equals { #[was("field")] column: String, value: form::Json } } }
    let old = json!({"mode": "all", "value": {"of": [{"mode": "not", "value": {"of": {"mode": "any", "value": {"of": [{"mode": "is", "value": {"field": null, "value": 1}}]}}}}]}});
    let (d, ch) = form::upgrade_from(Filter::RELEASES, &form::Ref::Const(now::Filter::SHAPE), Draft::at(1, old).expression("/value/of/0/value/of/value/of/0/value/field", "$f")).unwrap();
    assert_eq!(d.data, json!({"mode": "all", "value": {"of": [{"mode": "not", "value": {"of": {"mode": "any", "value": {"of": [{"mode": "equals", "value": {"column": null, "value": 1}}]}}}}]}}), "{ch:?}");
    assert_eq!(d.sources[0].path(), "/value/of/0/value/of/value/of/0/value/column");
    let _ = check::<now::Filter>(d);
}
/// Law: whatever was valid under the old form is, after the upgrade, valid, or a change says that a person is asked.
#[test]
fn law_no_silent_gap() {
    let docs = [json!({"mail": {"subject": "s"}, "to": "x"}), json!({"mail": {"subject": "s"}, "to": "x", "attempts": 100, "verify": true, "speed": "slow", "sender": "me", "recipients": [{"address": "a"}]}), json!({"mail": {"subject": "s"}, "to": "x", "attempts": 1, "token": "t"})];
    for d in docs {
        let (d, ch) = upgrade::<Notify>(Draft::at(2, d)).unwrap();
        let asked: Vec<_> = ch.iter().filter_map(|c| match c { Change::Asks { at } => Some(at.clone()), _ => None }).collect();
        for n in check::<Notify>(d).notes { assert!(asked.contains(&n.at), "{n:?}") }
    }
}
#[test]
fn the_lock_text_is_what_the_macro_reads() {
    let lock = include_str!("../forms.lock");
    assert!(lock.contains(&lock_text("http.request", 1, RequestInput::SHAPE)));
    let (d, ch) = upgrade::<RequestInput>(Draft::new(json!({"path": "/"}))).unwrap();
    assert_eq!((d.release, ch), (1, vec![])); // nothing changed, so it is still release 1
}
#[test]
fn covers_runs_at_run_time_too() {
    #[form(name = "A")] struct Old { #[allow(dead_code)] x: String }
    #[form] struct A { #[allow(dead_code)] x: String, #[allow(dead_code)] y: u32 }
    let text = form::covers_now("a@1", &form::release(1, Old::SHAPE), A::SHAPE).unwrap_err();
    assert!(text.starts_with("a@1 has /y not at all"), "{text}");
}

// ---------- output into input ----------
mod shop {
    use form::form;
    #[form] pub struct Order { pub id: String, pub total: u32, pub note: Option<String>, pub kind: Kind, pub lines: Vec<Line> }
    #[form] pub enum Kind { New, Paid, Lost }
    #[form] pub struct Line { #[ask("Article number")] pub sku: String, #[ask(length = ..=20)] pub text: String }
    #[form] pub struct Take { pub id: String, #[ask(range = 0..=100)] pub total: u32, pub note: String, pub kind: Kind2, pub lines: Vec<Line2>, pub due: String }
    #[form] pub enum Kind2 { New, Paid }
    #[form] pub struct Line2 { #[ask("SKU")] pub sku: String, #[ask(length = ..=40)] pub text: String }
}
#[test]
fn s10_output_into_input_names_the_place() {
    let g = fits(Aim::Output, shop::Order::SHAPE, shop::Take::SHAPE);
    let no: Vec<_> = g.iter().filter_map(|g| match g { Gap::No { at, .. } => Some(at.as_str()), _ => None }).collect();
    let maybe: Vec<_> = g.iter().filter_map(|g| match g { Gap::Unknown { at, .. } => Some(at.as_str()), _ => None }).collect();
    assert_eq!((no, maybe), (vec!["/kind/lost", "/due"], vec!["/total", "/note"])); // the label of /lines/*/sku and the wider limit of /lines/*/text say nothing
    assert!(fits(Aim::Output, shop::Line::SHAPE, shop::Line2::SHAPE).is_empty());
    assert_eq!(fits(Aim::Output, shop::Line2::SHAPE, shop::Line::SHAPE).len(), 1);
    assert!(fits(Aim::Output, Filter::SHAPE, Filter::SHAPE).is_empty()); // recursion ends
    assert!(fits(Aim::Output, Payout::SHAPE, Payout::SHAPE).iter().all(|g| matches!(g, Gap::Unknown { .. })));
    for s in [RequestInput::SHAPE, Chat::SHAPE] { assert!(!fits(Aim::Output, s, s).iter().any(|g| matches!(g, Gap::No { .. }))) }
}

// ---------- a tool for a language model ----------
#[test]
fn t15_pins_and_what_was_lost() {
    let (s, lost) = json_schema(Chat::SHAPE, &BTreeMap::new());
    assert_eq!(s["properties"]["options"]["allOf"][0]["anyOf"][0]["required"], json!(["effort"]));
    assert!(lost.iter().any(|l| l.0 == "/options/tuning"), "{lost:?}"); // the condition reads `/model`, outside of this object
    let (s, lost) = json_schema(Chat::SHAPE, &BTreeMap::from([("/model".into(), json!("o3"))]));
    assert_eq!(s["properties"]["options"]["required"], json!(["effort"])); // the pin has decided
    assert_eq!((s["properties"].get("model"), lost), (None, vec![("/options/tools".to_owned(), "the limit `unique_by`".to_owned())]));
    let (s, lost) = json_schema(Payout::SHAPE, &BTreeMap::from([("/sql".into(), json!("select 1")), ("/strict".into(), json!(true))]));
    assert!(!s.to_string().contains("password") && !s.to_string().contains("\"sql\""));
    let row = &s["properties"]["receivers"]["items"];
    assert_eq!(row["allOf"][0]["if"], json!({"properties": {"channel": {"const": "mail"}}, "required": ["channel"]}));
    assert!(["/db", "/auth/basic/password", "/receivers/*/iban", "/when"].iter().all(|p| lost.iter().any(|l| l.0 == *p)), "{lost:?}");
    let (s, _) = json_schema(Filter::SHAPE, &BTreeMap::new());
    assert_eq!(s["$ref"], "#/$defs/Filter");
    assert_eq!(s["$defs"]["Filter"]["oneOf"][0]["properties"]["value"]["properties"]["of"]["items"], json!({"$ref": "#/$defs/Filter"}));
    let _: (&Shape, Value) = (Auth::SHAPE, s);
}
/// Prints the documents of the report.
#[test]
fn print_documents() {
    let d = form::describe(Payout::SHAPE);
    println!("{}", serde_json::to_string(&d).unwrap());
    println!("{}", serde_json::to_string(&json_schema(Payout::SHAPE, &BTreeMap::from([("/sql".into(), json!("select 1")), ("/strict".into(), json!(true))]))).unwrap());
    println!("{}", serde_json::to_string(&upgrade::<Notify>(v1()).unwrap().0).unwrap());
}
/// The judge's duty 2: a union, list rows, a `Use`, a secret and two expressions through upgrade, check, run and editor document.
#[test]
fn the_mixed_form_through_the_years() {
    let d = Draft::new(json!({"database": null, "sql": "select 1", "to": [
        {"id": "1", "channel": "mail", "mail": null, "copy": ["c@x"]}, {"id": "2", "channel": "hook", "url": null, "sign": "s3cret-hook", "iban": "old"}],
        "auth": {"mode": "bearer", "value": {"token": "s3cret-token"}}, "when": "0 5 * * 1"}))
        .using("/database", "main", "postgres.database").expression("/to/0/mail", "$input.mail").expression("/to/1/url", "$env.hook");
    let (d, ch) = upgrade::<Payout>(d).unwrap();
    assert!(!format!("{ch:?}").contains("s3cret"));
    assert!(!ch.iter().any(|c| matches!(c, Change::Left { .. } | Change::Asks { .. })), "{ch:?}");
    assert_eq!(d.sources.iter().map(Source::path).collect::<Vec<_>>(), ["/db", "/receivers/0/address", "/receivers/1/url"]);
    assert_eq!(d.data["receivers"][1]["channel"], "webhook");
    let r = check::<Payout>(d);
    assert!(r.notes.is_empty(), "{:?}", r.notes);
    assert_eq!(r.aside, ["/receivers/1/iban"]);
    println!("{}", serde_json::to_string(&r.draft).unwrap());
    assert_eq!(r.secrets.iter().map(|s| s.at.as_str()).collect::<Vec<_>>(), ["/auth/value/token", "/receivers/1/sign"]);
    let p = r.valid.unwrap().fill(&BTreeMap::from([("/receivers/0/address".into(), json!("a@x")), ("/receivers/1/url".into(), json!("https://x"))])).valid.unwrap().ready().unwrap().take().unwrap();
    assert!(matches!(&p.receivers[0].target, Target::Mail { address, copy } if address == "a@x" && copy.len() == 1));
}
#[test]
fn s2_an_error_on_an_untouched_value_does_not_stop_the_editing() {
    let before = Draft::at(3, json!({"mail": {"subject": "s", "format": "html"}, "channel": "x", "to": 1, "attempts": 40, "speed": "slow", "tls": {"mode": "off"}, "sender": "a"}));
    let mut after = before.clone(); after.data["mail"]["subject"] = json!("t"); after.data["speed"] = json!("warp");
    let n = form::check_edit(form::Ref::Const(Notify::SHAPE), &before, after.clone(), &form::Env::new()).notes;
    assert_eq!(n.iter().map(|n| (n.at.as_str(), n.error)).collect::<Vec<_>>(), [("/speed", true), ("/attempts", false)]);
    assert!(check::<Notify>(after).valid.is_none()); // activation still refuses
}
#[test]
fn s4_a_text_that_became_a_secret_leaves_the_draft() {
    #[form(name = "A")] struct Old { #[allow(dead_code)] key: String }
    #[form] struct A { #[was("key")] #[was(beyond = ask)] #[allow(dead_code)] token: form::Secret }
    let old = form::release(1, Old::SHAPE);
    form::covers_now("a@1", &old, A::SHAPE).unwrap();
    let (d, _) = form::upgrade_from(&[old], &form::Ref::Const(A::SHAPE), Draft::new(json!({"key": "plain-key"}))).unwrap();
    let r = check::<A>(d);
    assert_eq!((r.draft.data, r.secrets[0].secret.reveal()), (json!({"token": {"held": r.secrets[0].id.clone().unwrap()}}), "plain-key"));
}
/// Law: no gap between two forms means that whatever passes the first passes the second.
#[test]
fn law_fits_and_check_agree() {
    let forms = [shop::Order::SHAPE, shop::Take::SHAPE, shop::Line::SHAPE, shop::Line2::SHAPE, RequestInput::SHAPE, Parameter::SHAPE];
    let docs = [json!({"sku": "a", "text": "b"}), json!({"sku": "a", "text": "x".repeat(30)}), json!({"name": "a", "value": "b"}), json!({"path": "/"}), json!({"id": "1", "total": 900, "kind": "lost", "lines": []}), json!({"id": "1", "total": 9, "kind": "new", "note": "n", "due": "d"})];
    let ok = |s: &'static Shape, d: &Value| form::check_shape(form::Ref::Const(s), Draft::new(d.clone())).valid.is_some();
    let mut clean = 0;
    for a in forms { for b in forms { if fits(Aim::Output, a, b).is_empty() { clean += 1; for d in &docs { assert!(!ok(a, d) || ok(b, d), "{} {} {d}", a.title(), b.title()) } } } }
    assert!(clean >= 5, "{clean}");
}
