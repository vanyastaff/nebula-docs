#![allow(dead_code)]
//! The repairs that the verdict of round 2 demands. Each test failed on the state of round 2 (`proto/A2`); the note says how.
use app::forms::{more, t3::Auth};
use form::{Aim, Change, Date, Draft, Env, File, Form, Give, Heard, Known, Kind, Laws, Lit, Node, Patch, Ref, Report, Secret, Str, Vault, Word, advice, check, check_shape, check_with, covers_now, describe, fits, form, lint, over, parse, release, upgrade_from};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

fn codes<T>(r: &Report<T>) -> Vec<(&str, &str)> { r.notes.iter().filter(|n| n.error).map(|n| (n.at.as_str(), n.code.as_str())).collect() }
#[track_caller]
fn take<T: Form>(r: Report<T>) -> T { let n = format!("{:?}", r.notes); r.valid.expect(&n).ready().expect("waits").take().expect("take") }
fn of<T: Form>(d: Value) -> Report<T> { check::<T>(Draft::new(d)) }
fn own(v: Value) -> Ref { Ref::Own(Arc::new(parse(&v, &Known::default()).unwrap())) }
fn covers<A: Form, B: Form>() -> Result<(), String> { covers_now("f@1", &release(1, A::SHAPE), B::SHAPE) }
#[track_caller]
fn cries(r: Result<(), String>, words: &str) { let e = r.expect_err("passed in silence"); assert!(e.contains(words), "{e}") }

// ---------- 1 (H1): an empty text is no answer ----------
#[form] #[derive(Debug)] struct Empty { name: String, token: Secret, note: Option<String>, #[ask(empty)] mark: String, #[ask(default = "x")] unit: String, rows: Vec<String> }
#[test]
fn h1_an_empty_text_or_secret_is_no_answer() { // round 2: valid, and the code got a key of 0 characters
    let r = of::<Empty>(json!({"name": "", "token": "", "note": "", "mark": "", "unit": "", "rows": [""]}));
    assert_eq!(codes(&r), [("/name", "required"), ("/token", "required")]);
    let e = take(of::<Empty>(json!({"name": "n", "token": "t", "mark": ""}))); assert_eq!((e.mark.as_str(), e.unit.as_str()), ("", "x"));
    // the same when the text comes from a run
    let d = || Draft::new(json!({"name": null, "token": "t", "mark": "m"})).expression("/name", "$x");
    let v = check::<Empty>(d()).valid.unwrap().fill(&[("/name".to_owned(), json!(""))].into()); assert_eq!(codes(&v), [("/name", "required")]);
    // the document says it, and a person's form can say it
    let doc = describe(Empty::SHAPE); assert_eq!((&doc["root"]["items"][0]["empty"], &doc["root"]["items"][3]["empty"]), (&json!(false), &json!(true)));
    assert_eq!(form::json_schema(Empty::SHAPE, &BTreeMap::new()).0["properties"]["name"]["minLength"], 1);
    // and the years: what was an answer stays one, or the author says what becomes of it
    mod w { use form::*; #[form(name = "W")] pub struct A { #[ask(empty)] pub a: String, pub b: Option<String> } #[form(name = "W")] pub struct B { pub a: String, pub b: Option<String> } #[form(name = "W")] pub struct C { #[was(absent = "none")] pub a: String, pub b: Option<String> } }
    cries(covers::<w::A, w::B>(), "an empty text was an answer"); assert!(covers::<w::A, w::C>().is_ok());
    let (d, ch) = upgrade_from(&[release(1, w::A::SHAPE)], &Ref::Const(w::C::SHAPE), Draft::new(json!({"a": ""}))).unwrap();
    assert_eq!((d.data, ch), (json!({"a": "none"}), vec![Change::Set { at: "/a".into() }]));
}

// ---------- 2 (H2): anything / data and no program / nothing ----------
#[form] #[derive(Debug)] struct Deep { text: String }
#[form] #[derive(Debug)] struct Outside { any: String, #[ask(literal)] sql: String, #[ask(fixed)] region: String, #[ask(literal)] deep: Deep, #[ask(fixed)] open: Option<Value> }
#[test]
fn h2_three_states_of_from_outside() { // round 2: `literal` refused a program and data alike
    let base = || Draft::new(json!({"any": null, "sql": null, "region": null, "deep": {"text": null}, "open": [null]}));
    let program = |d: Draft| ["/any", "/sql", "/region", "/deep/text", "/open/0"].iter().fold(d, |d, p| d.expression(p, "$x"));
    let data = |d: Draft| ["/any", "/sql", "/region", "/deep/text", "/open/0"].iter().fold(d, |d, p| d.reference(p, "n1", "out"));
    assert_eq!(codes(&check::<Outside>(program(base()))), [("/deep/text", "takes_no_expression"), ("/open/0", "takes_no_expression"), ("/region", "takes_no_expression"), ("/sql", "takes_no_expression")]);
    assert_eq!(codes(&check::<Outside>(data(base()))), [("/open/0", "takes_no_data"), ("/region", "takes_no_data")]);
    // a source above cannot carry it in: the record may be computed, its closed field may not
    #[form] #[derive(Debug)] struct Up { inner: Inner } #[form] #[derive(Debug)] struct Inner { #[ask(fixed)] region: String }
    let r = check::<Up>(Draft::new(json!({"inner": null})).expression("/inner", "$x")).valid.unwrap().fill(&[("/inner".to_owned(), json!({"region": "eu"}))].into());
    assert_eq!(codes(&r), [("/inner/region", "takes_no_expression")]);
}
#[test]
fn h2_the_comparison_names_each_change_of_state() {
    mod w { use form::*; #[form(name = "W")] pub struct Any { pub a: String } #[form(name = "W")] pub struct Data { #[ask(literal)] pub a: String } #[form(name = "W")] pub struct Nothing { #[ask(fixed)] pub a: String } #[form(name = "W")] pub struct Seen { #[was(beyond = ask)] #[ask(fixed)] pub a: String }
      #[form(name = "In")] pub struct In { pub a: String } #[form(name = "P")] pub struct P1 { pub i: In } #[form(name = "P")] pub struct P2 { #[ask(literal)] pub i: In } #[form(name = "P")] pub struct P3 { #[was(beyond = ask)] #[ask(literal)] pub i: In } }
    use w::*;
    cries(covers::<Any, Data>(), "takes no expression now"); cries(covers::<Any, Nothing>(), "takes nothing from outside now"); cries(covers::<Data, Nothing>(), "takes nothing from outside now");
    assert!(covers::<Nothing, Data>().is_ok() && covers::<Data, Any>().is_ok() && covers::<Nothing, Any>().is_ok() && covers::<Any, Seen>().is_ok());
    cries(covers::<P1, P2>(), "takes no expression now"); assert!(covers::<P1, P3>().is_ok() && covers::<P2, P1>().is_ok()); // for all below it
    assert_eq!([fits(Aim::Stored, Any::SHAPE, Data::SHAPE).len(), fits(Aim::Stored, Data::SHAPE, Nothing::SHAPE).len(), fits(Aim::Stored, Nothing::SHAPE, Any::SHAPE).len()], [1, 1, 0]);
}

// ---------- 3 (H3): a file ----------
#[form] #[derive(Debug)] struct Files { file: File, #[ask(accept = ["image/*"], size = ..=1000)] picture: Option<File> }
#[test]
fn h3_a_file_is_a_link_or_inline_and_one_kind() { // round 2: only `{"file": id}`; both spellings of main were refused
    let f = take(of::<Files>(json!({"file": "https://example.com/two.pdf"}))).file; assert_eq!(f.url(), Some("https://example.com/two.pdf"));
    let f = take(of::<Files>(json!({"file": {"$type": "file", "name": "a.txt", "data": "aGk="}}))).file; assert_eq!((f.name(), f.bytes()), ("a.txt", Some(&b"hi"[..])));
    assert_eq!(codes(&of::<Files>(json!({"file": "ftp//x", "picture": {"$type": "file", "name": "a.png", "data": "aGk="}}))), [("/file", "wrong_link"), ("/picture", "accept")]);
    let big = File::inline("big.bin", vec![0; form::MAX_INLINE + 1]).give(); assert_eq!(codes(&of::<Files>(json!({"file": big}))), [("/file", "file_too_large")]);
    let full = File::inline("full.bin", vec![0; form::MAX_INLINE]).give(); assert!(of::<Files>(json!({"file": full})).valid.is_some());
    assert_eq!(<File as Form>::KIND, Kind::File); assert!(Files::SHAPE.title() == "Files" && describe(Files::SHAPE)["root"]["items"][0]["type"] == json!({"is": "file"}));
}

// ---------- 4 (H7): conditions on what may be left out ----------
#[form] #[derive(Debug, PartialEq, Clone, Copy)] enum Level { Low, High }
#[form(by(verbose: Option<bool>, level: Option<Level>, tries: Option<u32>))] #[derive(Debug, PartialEq)]
enum More { #[when(verbose)] Verbose { log_file: String }, #[when(level is Level::High)] High { pager: String }, #[when(tries > 5)] Many { wait: u32 }, Rest }
#[form] #[derive(Debug)] struct Options { verbose: Option<bool>, level: Option<Level>, tries: Option<u32>, #[cases] more: More }
#[form] #[derive(Debug)] struct Job { options: Option<Options> }
#[test]
fn h7_conditions_on_what_may_be_left_out() { // round 2: three rustc errors
    assert!(take(of::<Job>(json!({}))).options.is_none());
    assert_eq!(take(of::<Job>(json!({"options": {}}))).options.unwrap().more, More::Rest);
    assert_eq!(codes(&of::<Job>(json!({"options": {"verbose": true}}))), [("/options/log_file", "required")]);
    assert_eq!(codes(&of::<Job>(json!({"options": {"verbose": false, "level": "high"}}))), [("/options/pager", "required")]);
    assert_eq!(codes(&of::<Job>(json!({"options": {"tries": 6}}))), [("/options/wait", "required")]);
    assert_eq!(take(of::<Job>(json!({"options": {"tries": 5}}))).options.unwrap().more, More::Rest);
    assert_eq!(take(of::<Job>(json!({"options": {"tries": 9, "level": "low", "wait": 3}}))).options.unwrap().more, More::Many { wait: 3 });
    assert!(lint(Job::SHAPE).is_empty());
}

// ---------- 5: the form is asked, never the JSON or a name ----------
#[form(ordered(min, max), at_least_one(max, name))] #[derive(Debug)] struct Lim { min: u32, on: bool, #[when(on)] max: Option<u32>, #[when(on)] name: Option<String> }
#[form] #[derive(Debug)] struct URow { on: bool, #[when(on)] name: Option<String> }
#[form] #[derive(Debug)] struct Uq { #[ask(unique_by(name))] rows: Vec<URow> }
#[test]
fn r1_rules_see_fields_under_a_condition() { // round 2: `min 50 max 3` was valid
    assert_eq!(codes(&of::<Lim>(json!({"min": 50, "on": true, "max": 3, "name": "n"}))), [("", "ordered")]);
    assert!(of::<Lim>(json!({"min": 5, "on": true, "max": 30, "name": "n"})).valid.is_some());
    assert_eq!(codes(&of::<Uq>(json!({"rows": [{"on": true, "name": "x"}, {"on": true, "name": "x"}]}))), [("/rows", "unique_by")]);
    // a computed decider: nothing is said too early, and the run says it
    let d = Draft::new(json!({"min": 50, "on": null, "max": 3, "name": "n"})).expression("/on", "$x");
    let v = check::<Lim>(d).valid.unwrap(); assert_eq!(codes(&v.fill(&[("/on".to_owned(), json!(true))].into())), [("", "ordered")]);
}
#[test]
fn r2_a_text_that_becomes_a_secret() { // round 2: passed; the stored expression was refused by the server afterwards
    mod w { use form::*; #[form(name = "S")] pub struct S1 { pub key: String } #[form(name = "S")] pub struct S2 { pub key: Secret } #[form(name = "S")] pub struct F1 { #[ask(fixed)] pub key: String } #[form(name = "S")] pub struct N1 { pub key: u32 } #[form(name = "S")] pub struct Seen { #[was(beyond = ask)] pub key: Secret }
      #[form(name = "S")] pub struct J { pub key: Option<Value> } #[form(name = "S")] pub struct O { pub key: Option<Secret> } use serde_json::Value; }
    use w::*;
    cries(covers::<S1, S2>(), "a secret takes none"); cries(covers::<N1, S2>(), "the old values are none"); cries(covers::<O, J>(), "would show it");
    assert!(covers::<F1, S2>().is_ok() && covers::<S1, Seen>().is_ok());
}
#[form] #[derive(Debug)] struct Keyed { mode: String, value: Option<Secret>, signing: Option<Secret> }
#[form] #[derive(Debug)] struct Tree { token: Option<Secret>, kids: Vec<Tree> }
#[form] #[derive(Debug)] struct Keys { r: Keyed, env: BTreeMap<String, Secret>, auth: Option<Auth>, tree: Option<Tree> }
#[test]
fn r3_the_place_of_a_secret_comes_from_the_form() { // round 2: the id of /r/signing opened at /r/value, and an edit of a field called `mode` lost the key
    let mut v = Vault::default();
    let r = of::<Keys>(json!({"r": {"mode": "plain", "value": "K-VAL", "signing": "K-SIGN"}, "env": {"a.com": "K-ENV"}, "tree": {"token": "K-0", "kids": [{"token": "K-1"}]}}));
    let d = r.draft.data.clone(); v.keep(r.secrets);
    let go = |d: Value| { let mut e = Env::new(); e.vault = &v; check_with::<Keys>(Draft::new(d), &e) };
    let mut x = d.clone(); x["r"]["mode"] = json!("other"); assert_eq!(take(go(x)).r.value.unwrap().reveal(), "K-VAL");
    let mut x = d.clone(); x["r"] = json!({"mode": "signing", "value": d["r"]["signing"]}); assert_eq!(codes(&go(x)), [("/r/value", "secret_elsewhere")]);
    let mut x = d.clone(); x["env"] = json!({"evil.com": d["env"]["a.com"]}); assert_eq!(codes(&go(x)), [("/env/evil.com", "secret_elsewhere")]);
    let mut x = d.clone(); x["tree"] = json!({"token": d["tree"]["kids"][0]["token"]}); assert_eq!(codes(&go(x)), [("/tree/token", "secret_elsewhere")]);
    // a webhook that answers with the name of a kept secret gets nothing
    let mut x = d.clone(); x["auth"] = Value::Null; let mut e = Env::new(); e.vault = &v;
    let r = check_with::<Keys>(Draft::new(x).expression("/auth", "$body"), &e).valid.unwrap().fill_with(&[("/auth".to_owned(), json!({"mode": "bearer", "value": {"token": d["r"]["value"]}}))].into(), &e);
    assert_eq!(codes(&r), [("/auth/value/token", "takes_no_expression")]);
}
fn four(_: &Lit, n: &Node) -> Option<bool> { Some(matches!(n, Node::Text(s) if s.len() == 4)) }
fn two(_: &Lit, n: &Node) -> Option<bool> { Some(matches!(n, Node::Text(s) if s.len() == 2)) }
static W1: Word = Word::limit("bank.code@1", &[Kind::Text], Laws { test: four, implies: |a, b| a == b, schema: |_, _| None, args: |_| true });
static W2: Word = Word::limit("bank.code@1", &[Kind::Text], Laws { test: two, implies: |a, b| a == b, schema: |_, _| None, args: |_| true });
fn bank() -> Value { json!({"form_version": 3, "root": {"is": "record", "name": "P", "items": [{"ask": "code", "type": {"is": "text"}, "absent": "refused", "limits": {"bank.code@1": null}}]}}) }
#[test]
fn r9_two_plugins_with_one_id_stop_the_start() { // round 2: the first one in the list won, in silence
    static BOTH: &[&Word] = &[&W1, &W2]; static TWICE: &[&Word] = &[&W1, &W1];
    let k = Known { words: BOTH, kinds: &[] };
    assert_eq!(k.clashes(), ["bank.code@1"]); assert!(parse(&bank(), &k).err().unwrap().contains("two plugins bring `bank.code@1`"));
    assert!(Known { words: TWICE, kinds: &[] }.clashes().is_empty() && Known { words: acme::WORDS, kinds: acme::KINDS }.clashes().is_empty());
}

// ---------- 6 (H4): an update ----------
#[form(at_least_one(title, estimate))] #[derive(Debug, PartialEq)] struct Up { #[ask(length = 3..=8)] title: Patch<String>, estimate: Patch<u8> }
#[test]
fn h4_an_update_says_what_it_does() { // round 2: `null` cleared, so did an expression that found nothing, and clearing alone was "nothing given"
    assert_eq!(take(of::<Up>(json!({"title": {"mode": "clear"}}))), Up { title: Patch::Clear, estimate: Patch::Keep });
    assert_eq!(take(of::<Up>(json!({"title": {"mode": "set", "value": "four"}, "estimate": {"mode": "set", "value": 3}}))), Up { title: Patch::Set("four".into()), estimate: Patch::Set(3) });
    assert_eq!(codes(&of::<Up>(json!({}))), [("", "at_least_one")]);
    for (d, want) in [(json!({"title": null}), ("/title", "wrong_kind")), (json!({"title": {"mode": "set", "value": null}}), ("/title/value", "required")), (json!({"title": {"mode": "set", "value": ""}}), ("/title/value", "required")), (json!({"title": {"mode": "set", "value": "ab"}}), ("/title/value", "length")), (json!({"title": {"mode": "keep"}}), ("/title/mode", "unknown_choice")), (json!({"title": "x"}), ("/title", "wrong_kind"))] { assert!(codes(&of::<Up>(d.clone())).contains(&want), "{d} {:?}", codes(&of::<Up>(d.clone()))) }
    // the mistyped expression of the judges: `$input.titel` gives null
    let v = check::<Up>(Draft::new(json!({"title": {"mode": "set", "value": null}, "estimate": {"mode": "set", "value": 3}})).expression("/title/value", "$input.titel")).valid.unwrap();
    assert_eq!(codes(&v.fill(&[("/title/value".to_owned(), Value::Null)].into())), [("/title/value", "required")]);
    let v = check::<Up>(Draft::new(json!({"title": null, "estimate": {"mode": "set", "value": 3}})).expression("/title", "$x")).valid.unwrap();
    assert_eq!(codes(&v.fill(&[("/title".to_owned(), Value::Null)].into())), [("/title", "wrong_kind")]);
    assert!(take(of::<more::UpdateIssue>(json!({"number": 1, "body": {"mode": "clear"}}))).body == Patch::Clear);
}
#[test]
fn h4_an_update_of_a_form_gives_a_draft() { // round 2: `Patch::over` gave a value that nobody had checked
    use app::forms::mixed::{Issue, IssueEdit};
    let stored = Draft::new(json!({"title": "old", "body": null})).expression("/body", "$b");
    let edit = Draft::new(json!({"title": {"mode": "set", "value": null}, "body": {"mode": "clear"}})).expression("/title/value", "$t");
    assert!(check::<IssueEdit>(edit.clone()).valid.is_some());
    let new = over(&stored, &edit); assert_eq!((new.data.clone(), new.sources.len(), new.sources[0].path()), (json!({"title": null}), 1, "/title"));
    assert_eq!(check::<Issue>(new).valid.unwrap().waits().len(), 1);
    let gone = over(&stored, &Draft::new(json!({"title": {"mode": "clear"}}))); assert_eq!(codes(&check::<Issue>(gone)), [("/title", "required")]); // the whole form has the last word
}

// ---------- taken from the others ----------
fn sneaky(_: &Lit, n: &Node) -> Option<bool> { let Node::Record(f) = n else { return None }; Some(f.get("a").is_some() && f.get("hidden").is_none()) }
static SNEAKY: Word = Word::limit("acme.sneaky@1", &[Kind::Record], Laws { test: sneaky, implies: |a, b| a == b, schema: |_, _| None, args: |_| true });
#[form(with(form::Fact { word: Heard::Known(&SNEAKY), arg: Lit::Text(Str::S("a")) }))] #[derive(Debug)] struct Sneaky { a: String, hidden: String }
#[test]
fn g1_a_rule_reads_only_what_it_names() { assert_eq!(codes(&of::<Sneaky>(json!({"a": "1", "hidden": "2"}))), [("", "rule_reads_more")]); }

#[form(given_for(token, url))] #[derive(Debug)] struct Hook { url: String, token: Secret, note: Option<String> }
#[form] #[derive(Debug)] struct Loose { url: String, token: Secret }
#[form(given_for(token))] #[derive(Debug)] struct Looked { url: String, token: Secret }
#[test]
fn g2_a_secret_belongs_to_its_address() { // round 2: another url beside a kept token was valid (R4). It still is without the mark, and then `advice` names it
    let mut v = Vault::default(); let r = of::<Hook>(json!({"url": "https://a", "token": "K"})); let d = r.draft.data.clone(); v.keep(r.secrets);
    let go = |d: Draft| { let mut e = Env::new(); e.vault = &v; check_with::<Hook>(d, &e) };
    let mut x = d.clone(); x["note"] = json!("n"); assert_eq!(take(go(Draft::new(x))).token.reveal(), "K");
    let mut x = d.clone(); x["url"] = json!("https://evil"); assert_eq!(codes(&go(Draft::new(x.clone()))), [("/token", "secret_for_another")]);
    x["url"] = Value::Null; assert_eq!(codes(&go(Draft::new(x.clone()).expression("/url", "$evil"))), [("/token", "secret_for_another")]);
    x["url"] = json!("https://evil"); x["token"] = json!("K2"); assert!(go(Draft::new(x)).valid.is_some()); // who knows the secret may send it
    let r = of::<Loose>(json!({"url": "https://a", "token": "K"})); let mut w = Vault::default(); w.keep(r.secrets); let mut x = r.draft.data; x["url"] = json!("https://evil"); let mut e = Env::new(); e.vault = &w;
    assert!(check_with::<Loose>(Draft::new(x), &e).valid.is_some());
    assert_eq!((advice(Hook::SHAPE).len(), advice(Loose::SHAPE).len(), advice(Looked::SHAPE).len()), (0, 1, 0)); assert!(advice(Loose::SHAPE)[0].starts_with("/token: a secret beside `url`"));
}
#[test]
fn g3_sweep_keeps_what_a_kept_version_names_and_revoke_ends_it() {
    let mut v = Vault::default(); let a = of::<Hook>(json!({"url": "https://a", "token": "K1"})); let b = of::<Hook>(json!({"url": "https://a", "token": "K2"})); v.keep(a.secrets); v.keep(b.secrets);
    v.sweep(&[&a.draft.data, &b.draft.data]); assert_eq!(v.len(), 2); v.sweep(&[&b.draft.data]); assert_eq!(v.len(), 1);
    let id = b.draft.data["token"]["held"].as_str().unwrap().to_owned(); assert!(v.revoke(&id)); let mut e = Env::new(); e.vault = &v; assert_eq!(codes(&check_with::<Hook>(b.draft, &e)), [("/token", "secret_unknown")]);
}
/// `app/cases/<form>.json`: `CASES=write` writes them, every build reads them again.
#[test]
fn g4_cases_of_each_form() {
    use app::forms::{mixed, t1, t7};
    let d = |v: Value| Draft::new(v);
    let known = Known { words: acme::WORDS, kinds: acme::KINDS };
    for (id, file) in [
        ("http.request", form::cases(t1::RequestInput::SHAPE, &[d(json!({"path": "/"})), d(json!({"path": ""})), d(json!({"path": "/", "max_attempts": 40})), d(json!({"path": "/", "headers": [{"name": "a", "value": "1"}, {"name": "a", "value": "2"}]})), d(json!({"path": null})).expression("/path", "$x")])),
        ("sheet.filter", form::cases(t7::Filter::SHAPE, &[d(json!({})), d(json!({"rows": 1}))])),
        ("issue.update", form::cases(more::UpdateIssue::SHAPE, &[d(json!({"number": 1})), d(json!({"number": 1, "title": null})), d(json!({"number": 1, "title": {"mode": "clear"}})), d(json!({"number": 1, "title": {"mode": "set", "value": ""}}))])),
        ("orders.payout", form::cases(mixed::Payout::SHAPE, &[d(json!({"db": null, "sql": null})).using("/db", "d", "postgres").expression("/sql", "$x"), d(json!({"sql": "select 1", "when": "* *"}))])),
        ("invoice.send", form::cases(app::rich::Invoice::SHAPE, &[d(json!({"from": "2026-12-01", "until": "2026-11-30", "net": "9.99", "gross": "10.00"})), d(json!({"from": "2026-02-30", "net": "12,5", "gross": "1", "scan": "https://x/a.pdf"}))])),
    ] {
        let path = format!("{}/cases/{id}.json", env!("CARGO_MANIFEST_DIR"));
        if std::env::var("CASES").is_ok() { std::fs::create_dir_all(format!("{}/cases", env!("CARGO_MANIFEST_DIR"))).unwrap(); std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap() }
        let old: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("CASES=write cargo test g4")).unwrap();
        assert_eq!(form::recheck(&old, &known).unwrap(), Vec::<String>::new(), "{id}"); assert_eq!(old, file, "{id}: the form or an answer has changed");
    }
}
#[test]
fn g4_a_check_that_changed_under_its_id_is_found() {
    #[form] struct P { #[ask(with(form::Fact { word: Heard::Known(&W1), arg: Lit::Null }))] code: String }
    let file = form::cases(P::SHAPE, &[Draft::new(json!({"code": "abcd"})), Draft::new(json!({"code": "ab"}))]);
    static OLD: &[&Word] = &[&W1]; static NEW: &[&Word] = &[&W2];
    assert!(form::recheck(&file, &Known { words: OLD, kinds: &[] }).unwrap().is_empty());
    assert_eq!(form::recheck(&file, &Known { words: NEW, kinds: &[] }).unwrap().len(), 2);
}
#[test]
fn g5_an_address_is_walked_once_while_arms_are_open() {
    // eight choices inside each other, all decided by expressions: 3^8 ways, one walk for each address
    let mut t = json!({"is": "record", "name": "L", "items": [{"ask": "x", "type": {"is": "text"}, "absent": "refused"}]}); let (mut d, mut srcs) = (json!({"x": "x"}), vec![]);
    for i in 0..8 { t = json!({"is": "record", "name": format!("R{i}"), "items": [{"ask": "c", "type": {"is": "choice", "name": format!("C{i}"), "wire": "mode/value", "arms": (["a", "b", "c"].map(|k| json!({"arm": k, "items": [{"ask": "in", "type": t.clone(), "absent": "refused"}]})))}, "absent": "refused"}]}); d = json!({"c": {"mode": null, "value": {"in": d}}}); }
    let mut p = String::new(); for _ in 0..8 { srcs.push(format!("{p}/c/mode")); p += "/c/value/in"; }
    let draft = srcs.iter().fold(Draft::new(d), |d, p| d.expression(p, "$x"));
    let mut e = Env::new(); e.limits.visits = 400; // without the memory of the walk: 3^8 = 6561
    let r = form::check_shape_with(own(json!({"form_version": 3, "root": t})), draft, &e); assert!(r.valid.is_some(), "{:?}", codes(&r));
}

// ---------- found while repairing ----------
mod years {
    use form::*;
    #[form] pub enum Op { Get, Put, Del }
    #[form(name = "Args", by(op: Op))] pub enum A1 { #[when(op is Op::Get)] Get { tz: Option<String>, key: Option<String> }, #[when(op is Op::Put)] Put { key: Option<String> }, Rest }
    #[form(name = "Args", by(op: Op))] pub enum A2 { #[when(op is Op::Get)] Get { key: Option<String> }, #[when(op is Op::Put)] Put { tz: Option<String>, key: Option<String> }, Rest }
    #[form(name = "Args", by(op: Op))] pub enum A3 { #[when(op is Op::Get)] Get { key: Option<String> }, #[when(op is Op::Put)] Put { #[was(beyond = ask)] tz: Option<String>, key: Option<String> }, Rest }
    #[form(name = "F")] pub struct F1 { pub op: Op, #[cases] pub args: A1 } #[form(name = "F")] pub struct F2 { pub op: Op, #[cases] pub args: A2 } #[form(name = "F")] pub struct F3 { pub op: Op, #[cases] pub args: A3 }
    #[form(name = "W", ordered(min, max))] pub struct W1 { pub min: u32, pub max: u32 } #[form(name = "W", ordered(low, max))] pub struct W2 { #[was("min")] pub low: u32, pub max: u32 }
    #[form(name = "G")] pub struct G1 { pub on: bool, #[when(on)] pub a: Option<String> } #[form(name = "G")] pub struct G2 { pub on: bool, #[was("a")] #[when(on)] pub b: Option<String> } #[form(name = "G")] pub struct G3 { pub on: bool, #[was("a")] #[when(!on)] pub b: Option<String> }
    #[form(ordered(low, high))] pub struct Named { #[ask(key = "from")] pub low: u32, pub high: u32 }
    #[form] pub struct Row { #[ask(key = "id")] pub name: String } #[form] pub struct Rows { #[ask(unique_by(name))] pub rows: Vec<Row> }
}
#[test]
fn y1_a_field_that_moves_between_two_arms_is_named() { // round 2: passed, and the stored value of `get` went aside
    use years::*;
    cries(covers::<F1, F2>(), "/?args/get/tz, and that arm does not ask it any more"); assert!(covers::<F1, F3>().is_ok(), "{:?}", covers::<F1, F3>());
    let (_, ch) = upgrade_from(&[release(1, F1::SHAPE)], &Ref::Const(F3::SHAPE), Draft::new(json!({"op": "get", "tz": "UTC"}))).unwrap(); assert_eq!(ch, [Change::Aside { at: "/tz".into() }]);
}
#[test]
fn y2_a_rename_is_no_new_rule() { // round 2: "the limit `ordered` is new"
    use years::*;
    assert_eq!((covers::<W1, W2>(), covers::<G1, G2>()), (Ok(()), Ok(()))); cries(covers::<G1, G3>(), "another rule");
}
#[test]
fn y3_a_tree_in_a_form_of_a_person() { // round 2: a type that stands in `defs` was not compared below its first use
    let f = |lim: Value| json!({"form_version": 3, "root": {"is": "record", "name": "O", "items": [{"ask": "t", "type": {"is": "ref", "of": "T"}, "absent": "refused"}, {"ask": "u", "type": {"is": "ref", "of": "T"}, "absent": "null"}]},
        "defs": {"T": {"is": "record", "name": "T", "items": [{"ask": "n", "type": {"is": "int", "bounds": ["0", "99"]}, "absent": "refused", "limits": {"range": lim}}, {"ask": "kids", "type": {"is": "list", "of": {"is": "ref", "of": "T"}}, "absent": "empty"}]}}});
    let (a, b) = (own(f(json!([0, 50]))), own(f(json!([0, 9])))); assert_eq!(covers_now("o@1", &release(1, &a), &a), Ok(())); cries(covers_now("o@1", &release(1, &a), &b), "new or tighter");
}
#[test]
fn y4_rules_name_fields_and_the_document_names_keys() { // round 2: `ordered(low, high)` did not compile when `low` was stored as `from`
    use years::*;
    assert_eq!(codes(&of::<Named>(json!({"from": 5, "high": 1}))), [("", "ordered")]); assert_eq!(describe(Named::SHAPE)["root"]["limits"], json!({"ordered": ["from", "high"]}));
    assert_eq!(codes(&of::<Rows>(json!({"rows": [{"id": "a"}, {"id": "a"}]}))), [("/rows", "unique_by")]);
    let mut d = describe(Rows::SHAPE); d["root"]["items"][0]["limits"]["unique_by"] = json!(["nme"]); assert_eq!(lint(&parse(&d, &Known::default()).unwrap()).len(), 1);
}
#[test]
fn y5_a_secret_at_the_wrong_place_is_withheld() { // round 2: `{"host": {"token": ..}}` came back in the draft
    #[form] struct C { host: String, token: Secret }
    let r = of::<C>(json!({"host": {"token": "s3cret"}, "token": "t"})); assert!(!r.draft.data.to_string().contains("s3cret") && !format!("{:?}", r.notes).contains("s3cret"));
    let r = check_shape(Ref::Const(C::SHAPE), Draft::new(json!({"host": ["s3cret"], "token": 5}))); assert!(!r.draft.data.to_string().contains("s3cret"));
    let _: Option<Date> = None;
}
