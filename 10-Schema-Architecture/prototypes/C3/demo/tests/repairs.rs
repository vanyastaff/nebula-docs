//! The repairs that the verdict of round 2 demands, each with the test that failed before.
//! `cargo test -p demo --test repairs -- --nocapture`
#![allow(dead_code)]
use demo::nine::*;
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;

fn k() -> Kinds {
    demo::kinds()
}
fn form(v: Value) -> Form {
    Form::from_json(&v).unwrap().freeze(&k()).unwrap_or_else(|e| panic!("{e:?}"))
}
/// `ok`, what is wrong, or `waits: ..`; then what stands aside.
fn say(f: &Form, d: Value, sources: Value) -> String {
    let t = Tree::read(d, from_value(sources).unwrap()).unwrap();
    match check(f, &k(), t) {
        Err(r) => r.lines().join(", "),
        Ok(v) => {
            let aside = v.report.aside.clone();
            match v.ready() {
                Ok(_) if aside.is_empty() => "ok".into(),
                Ok(_) => format!("ok, aside {}", aside.join(" ")),
                Err(_) => "waits".into(),
            }
        }
    }
}
fn of<T: Rooted>(d: Value) -> String {
    let e = T::edition();
    assert_eq!(e.admit(&k()), [], "{}", T::ID);
    say(&e.form, d, json!([]))
}
fn code<T: Rooted>(d: Value) -> T {
    let v = check(&T::edition().form, &k(), d.into()).unwrap_or_else(|r| panic!("{:?}", r.lines()));
    v.ready().unwrap().take().unwrap()
}
fn ex(p: &str) -> Value {
    json!([{"kind": "expression", "path": p, "text": "$x"}])
}
fn rf(p: &str) -> Value {
    json!([{"kind": "reference", "path": p, "node": "a", "output": "/x"}])
}
fn gaps(a: &Form, b: &Form) -> Vec<String> {
    let p = plan(&k(), a, b, &Moves::default(), Goal::Upgrade);
    p.gaps.iter().map(|g| format!("{:?} {} {}", g.harm, g.at, g.code)).collect()
}

// ---------- H1
/// Every required text and secret of the nine forms gets `""`, one after another.
#[test]
fn h1_empty_is_no_answer_in_the_nine_forms() {
    let forms: Vec<(&str, &Form, Value)> = vec![
        ("http.api", &ApiConfig::edition().form, json!({"base_url": "https://x"})),
        ("postgres.database", &DatabaseConfig::edition().form, json!({"host": "h", "database": "d"})),
        ("postgres.query", &StatementInput::edition().form, json!({"sql": "select 1"})),
        ("core.datetime format", &DateTimeInput::edition().form, json!({"op": "format", "input": "x", "format": "%Y"})),
        ("core.datetime diff", &DateTimeInput::edition().form, json!({"op": "diff", "from": "x", "to": "y", "unit": "days"})),
        ("core.if", &IfInput::edition().form, json!({"condition": {"mode": "leaf", "value": {"field": "a", "op": "eq"}}})),
        ("core.switch", &SwitchInput::edition().form, json!({"cases": [{"port": "p", "condition": {"mode": "leaf", "value": {"field": "a", "op": "eq"}}}]})),
        ("oauth2 code", &OAuth2Properties::edition().form, json!({"mode": "authorization_code", "value": {"client": {"client_id": "a", "client_secret": "S"}, "auth_url": "https://a", "token_url": "https://t", "redirect_uri": "https://r", "auth_style": "header"}})),
        ("oauth2 client", &OAuth2Properties::edition().form, json!({"mode": "client_credentials", "value": {"client": {"client_id": "a", "client_secret": "S"}, "token_url": "https://t", "auth_style": "header"}})),
        ("signing_key", &SigningKey::edition().form, json!({"key": "S", "algorithm": "sigv4"})),
        ("shared_key", &SharedKey::edition().form, json!({"key": "S"})),
    ];
    fn texts(v: &Value, at: &str, out: &mut Vec<String>) {
        match v {
            Value::String(_) => out.push(at.into()),
            Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| texts(v, &format!("{at}/{i}"), out)),
            Value::Object(o) => o.iter().for_each(|(k, v)| texts(v, &format!("{at}/{k}"), out)),
            _ => {}
        }
    }
    let mut n = 0;
    for (name, f, doc) in forms {
        assert_eq!(say(f, doc.clone(), json!([])), "ok", "{name}");
        let mut all = vec![];
        texts(&doc, "", &mut all);
        for p in all {
            let (_, at) = place(f, &doc.clone().into(), &p);
            let Some(at) = at.filter(|at| matches!(f.node(*at).shape, Shape::Text | Shape::Secret)) else {
                continue;
            };
            let mut d = doc.clone();
            *d.pointer_mut(&p).unwrap() = json!("");
            let want = if f.node(at).empty { "ok".into() } else { format!("{p} required") };
            assert_eq!(say(f, d, json!([])), want, "{name}");
            println!("{name}: {p} = \"\" -> {want}");
            n += 1
        }
    }
    assert_eq!(n, 22);
    // One field may be empty, and says so.
    let d = code::<DateTimeInput>(json!({"op": "format", "input": "x", "format": ""}));
    assert_eq!(d.format.as_deref(), Some(""));
}
#[test]
fn h1_what_may_be_left_out_may_be_empty() {
    #[derive(Debug, Form)]
    #[form(id = "e", unreleased)]
    struct E {
        name: Option<String>,
        #[ask(absent = "x")]
        with: String,
        list: Vec<String>,
        #[ask(empty)]
        may: String,
        patch: Patch<String>,
        #[ask(empty)]
        patch2: Patch<String>,
        s: Option<Secret>,
    }
    assert_eq!(of::<E>(json!({"name": "", "with": "", "list": ["", "x"], "may": "", "s": ""})), "ok");
    assert_eq!(of::<E>(json!({"may": "a", "patch": {"mode": "set", "value": ""}})), "/patch/value required");
    assert_eq!(of::<E>(json!({"may": "a", "patch2": {"mode": "set", "value": ""}})), "ok");
    // In the plan: `""` was an answer and is none any more.
    let f = |empty: Value| form(json!({"record": [{"key": "a", "shape": empty}]}));
    let (a, b) = (f(json!({"is": "text", "empty": true})), f(json!({"is": "text"})));
    assert_eq!(gaps(&a, &b), ["Breaks /a empty_is_no_answer"]);
    assert!(gaps(&b, &a).is_empty());
}

// ---------- H2
/// Anything; data but no program; nothing.
#[test]
fn h2_three_states_of_from_outside() {
    let sql = &StatementInput::edition().form;
    let d = || json!({"sql": null});
    // Main: a reference is right and waits; a program is refused.
    assert_eq!(say(sql, d(), rf("/sql")), "waits");
    assert_eq!(say(sql, d(), ex("/sql")), "/sql no_expression");
    #[derive(Debug, Form)]
    #[form(id = "hand", unreleased)]
    struct Hand {
        #[ask(by_hand)]
        region: String,
        #[ask(by_hand)]
        tags: BTreeMap<String, Value>,
    }
    let f = &Hand::edition().form;
    assert_eq!(say(f, json!({"region": null}), rf("/region")), "/region nothing_from_outside");
    assert_eq!(say(f, json!({"region": null}), ex("/region")), "/region no_expression");
    assert_eq!(say(f, json!({"region": "a", "tags": {"x": {"y": null}}}), rf("/tags/x/y")), "/tags/x/y nothing_from_outside");
    // The comparison names each step.
    let g = |flag: Value| {
        let mut s = json!({"is": "text"});
        s.as_object_mut().unwrap().extend(flag.as_object().unwrap().clone());
        form(json!({"record": [{"key": "a", "shape": s}]}))
    };
    let (any, data, none) = (g(json!({})), g(json!({"fixed": true})), g(json!({"by_hand": true})));
    assert_eq!(gaps(&any, &data), ["Computed /a no_expression_any_more"]);
    assert_eq!(gaps(&data, &none), ["Computed /a no_data_any_more"]);
    assert_eq!(gaps(&any, &none), ["Computed /a no_expression_any_more", "Computed /a no_data_any_more"]);
    assert!(gaps(&none, &data).is_empty() && gaps(&data, &any).is_empty() && gaps(&none, &any).is_empty());
}

// ---------- H3
#[derive(Debug, Form)]
#[form(id = "app", unreleased)]
struct App {
    #[ask(accept(".pdf", "image/*"), max_size = 8)]
    resume: File,
    #[ask(each(max_size = 8), length = 0..=2)]
    extra: Vec<File>,
}
#[test]
fn h3_a_file_as_link_and_inline() {
    let pdf = json!({"$type": "file", "name": "cv.pdf", "data": "JVBERi0xLjc="});
    let a: App = code(json!({"resume": pdf, "extra": [pdf, "https://example.com/big.iso"]}));
    assert_eq!(a.resume.body, Body::Inline(b"%PDF-1.7".to_vec()));
    assert_eq!(a.extra[1], File::link("https://example.com/big.iso"));
    assert_eq!(of::<App>(json!({"resume": "https://example.com/two.pdf"})), "ok");
    let with = |k: &str, v: Value| {
        let mut p = pdf.clone();
        p[k] = v;
        of::<App>(json!({"resume": p}))
    };
    // The size is measured; one that says something else is a lie.
    assert_eq!(with("size", json!(8)), "ok");
    assert_eq!(with("size", json!(7)), "/resume file_size_lies");
    assert_eq!(with("data", json!("JVBERi0xLjctMTIz")), "/resume file_size");
    // The bytes of a PDF under another name are still a PDF (main decides the same); others are not.
    assert_eq!(with("name", json!("cv.exe")), "ok");
    assert_eq!(of::<App>(json!({"resume": File::inline("cv.exe", b"MZ").give()})), "/resume file_kind");
    assert_eq!(with("data", json!("bm90IHBkZg==")), "/resume file_is_something_else");
    assert_eq!(with("data", json!("no base64")), "/resume not_a_file");
    assert_eq!(of::<App>(json!({"resume": "/tmp/a.pdf"})), "/resume not_a_file");
    assert_eq!(of::<App>(json!({"resume": 1, "extra": [pdf, {"name": "a", "data": ""}]})), "/extra/1 not_a_file, /resume not_a_file");
    // At most 512 KiB inside of a document.
    #[derive(Debug, Form)]
    #[form(id = "any", unreleased)]
    struct Any {
        f: File,
    }
    let big = |n: usize| of::<Any>(json!({"f": File::inline("a.bin", &vec![7; n]).give()}));
    assert_eq!((big(512 * 1024).as_str(), big(512 * 1024 + 1).as_str()), ("ok", "/f file_too_large_here"));
    // A link that is only known in the run.
    let f = &App::edition().form;
    let v = check(f, &k(), Tree::read(json!({"resume": null}), from_value(ex("/resume")).unwrap()).unwrap()).unwrap();
    let late = |v2: Value| {
        let r = settle(f, &k(), &v, &BTreeMap::from([("/resume".to_owned(), v2)]), &|_, _| Err(String::new()));
        r.map(|r| r.take::<App>().unwrap().resume).map_err(|r| r.lines().join(", "))
    };
    assert_eq!(late(json!("https://a.b/x.pdf")), Ok(File::link("https://a.b/x.pdf")));
    assert_eq!(late(json!("x.pdf")), Err("/resume not_a_file".into()));
    // And a program inside of a file is none: it stands for the whole of it.
    let inside = Tree::read(json!({"resume": {"$type": "file", "url": null}}), from_value(ex("/resume/url")).unwrap());
    println!("inside: {:?}", check(f, &k(), inside.unwrap()).map(|v| v.report.waiting).map_err(|r| r.lines()));
}

// ---------- H7, H8
#[derive(Debug, Clone, Copy, PartialEq, Form)]
enum Level {
    Low,
    High,
}
/// Main's `Options` (`crates/schema/tests/nested_conditions.rs`) and the deciders of its docs.
#[derive(Debug, Form)]
struct Options {
    cached: Option<bool>,
    level: Option<Level>,
    #[ask(when(cached), must)]
    cache_key: Option<String>,
    #[ask(when(level == Level::High), must)]
    why: Option<String>,
    token: Option<String>,
}
#[derive(Debug, Form)]
#[form(id = "request", unreleased)]
struct Request {
    model: String,
    retries: Option<u32>,
    #[ask(when(retries > 5), must)]
    pause: Option<u32>,
    #[ask(within(token: when(model != "local")))]
    options: Option<Options>,
}
#[test]
fn h7_optional_answers_decide() {
    let r = |retries: Value| of::<Request>(json!({"model": "a", "retries": retries}));
    assert_eq!((r(json!(null)).as_str(), r(json!(5)).as_str(), r(json!(6)).as_str()), ("ok", "ok", "/pause required"));
    let o = |o: Value| of::<Request>(json!({"model": "a", "options": o}));
    assert_eq!(o(json!({"cached": true})), "/options/cache_key required");
    assert_eq!(o(json!({"cached": false, "level": "low"})), "ok");
    assert_eq!(o(json!({"level": "high"})), "/options/why required");
}
/// Left out, `{}`, filled.
#[test]
fn h8_conditions_reach_into_an_optional_struct() {
    assert_eq!(of::<Request>(json!({"model": "local"})), "ok");
    assert_eq!(of::<Request>(json!({"model": "local", "options": {}})), "ok");
    assert_eq!(of::<Request>(json!({"model": "deep", "options": {"token": "T"}})), "ok");
    assert_eq!(of::<Request>(json!({"model": "local", "options": {"token": "T"}})), "ok, aside /options/token");
    #[derive(Debug, Form)]
    struct Need {
        #[ask(must)]
        token: Option<String>,
    }
    #[derive(Debug, Form)]
    #[form(id = "need", unreleased)]
    struct Outer {
        model: String,
        #[ask(within(token: when(model == "deep")))]
        options: Option<Need>,
        #[ask(within(token: when(model == "deep")))]
        rows: Option<Vec<Need>>,
    }
    assert_eq!(of::<Outer>(json!({"model": "deep"})), "ok");
    assert_eq!(of::<Outer>(json!({"model": "deep", "options": {}, "rows": [{"token": "a"}, {}]})), "/options/token required, /rows/1/token required");
    assert_eq!(of::<Outer>(json!({"model": "local", "options": {}, "rows": [{}]})), "ok");
}

// ---------- rules with three answers, presence with a condition of its own
#[test]
fn h6_owed_under_a_condition_and_the_finding_at_its_place() {
    let f = &DateTimeInput::edition().form;
    let d = |v: Value| of::<DateTimeInput>(v);
    assert_eq!(d(json!({"op": "format", "input": "x"})), "/format required");
    assert_eq!(d(json!({"op": "parse", "input": "x"})), "ok");
    assert_eq!(d(json!({"op": "parse", "input": "x", "format": "%Y"})), "ok");
    assert_eq!(d(json!({"op": "add", "input": "x", "unit": "days", "amount": 1, "format": "%Y"})), "ok, aside /format");
    assert_eq!(say(f, json!({"op": null, "input": "x"}), ex("/op")), "waits");
    // Against itself nothing changes. Owed for one more operation: stored nodes may have none.
    assert!(gaps(f, f).is_empty());
    let mut j = f.to_json().to_string();
    let was = r#""must_when":{"is":[{"path":"/op"},["format"]]}"#;
    assert!(j.contains(was), "{j}");
    j = j.replace(was, r#""must_when":{"is":[{"path":"/op"},["format","parse"]]}"#);
    let more = form(nebula_form::serde_json::from_str(&j).unwrap());
    assert_eq!(gaps(f, &more), ["Breaks /format no_answer"]);
    assert!(gaps(&more, f).is_empty());
}
#[derive(Debug, Form)]
#[form(id = "count", unreleased, rule(at_least_one(text, url)), rule(at_most_one(url, file)))]
struct Count {
    #[ask(key = "body")]
    text: Option<String>,
    url: Option<String>,
    file: Option<String>,
}
#[test]
fn h12_rules_that_count_and_wait() {
    let f = &Count::edition().form;
    assert_eq!(of::<Count>(json!({})), " at_least_one");
    assert_eq!(of::<Count>(json!({"body": "", "url": ""})), " at_least_one");
    assert_eq!(of::<Count>(json!({"body": "a"})), "ok");
    assert_eq!(of::<Count>(json!({"url": "a", "file": "b"})), " at_most_one");
    // Decided although one part is open; waits when that part can still turn it.
    assert_eq!(say(f, json!({"body": "a", "url": null}), ex("/url")), "waits");
    assert_eq!(say(f, json!({"url": null}), ex("/url")), "waits");
    assert_eq!(say(f, json!({"url": "a", "file": "b", "body": null}), ex("/body")), " at_most_one");
}
/// The judge's case: `max` may still go aside, so nobody says that it is too small.
#[test]
fn no_refusal_before_the_answer_is_known() {
    #[derive(Debug, Form)]
    #[form(id = "early", unreleased, rule(ordered(min, max)))]
    struct Early {
        min: u32,
        on: bool,
        #[ask(when(on), must)]
        max: Option<u32>,
    }
    let f = &Early::edition().form;
    assert_eq!(say(f, json!({"min": 50, "on": null, "max": 3}), ex("/on")), "waits");
    assert_eq!(of::<Early>(json!({"min": 50, "on": false, "max": 3})), "ok, aside /max");
    assert_eq!(of::<Early>(json!({"min": 50, "on": true, "max": 3})), " ordered");
}

// ---------- nothing that the form forbids, nothing refused that it allows
#[derive(Debug, Clone, PartialEq, Form)]
#[form(id = "ch", unreleased, rule(ordered(lo, hi)))]
struct Ch {
    mode: String,
    #[ask(when(mode == "on"))]
    note: Option<String>,
    #[ask(absent = 1)]
    lo: u32,
    #[ask(absent = 9)]
    hi: u32,
    #[ask(limit = 1..=5, absent = 2)]
    stars: u32,
}
#[derive(Debug, Form)]
#[form(id = "ch.update", unreleased)]
struct ChU {
    change: Changed<Ch>,
}
#[test]
fn r10_a_change_is_checked_on_top_of_what_is_there() {
    let old: Ch = code(json!({"mode": "on", "note": "N", "lo": 2, "hi": 5}));
    let go = |d: Value| {
        let u: ChU = code(json!({"change": d}));
        u.change.over(&old, &k()).map_err(|r| r.lines().join(", "))
    };
    // Before: `mode` off with a note that nobody asks.
    let off = go(json!({"mode": {"mode": "set", "value": "off"}})).unwrap();
    assert_eq!((off.mode.as_str(), off.note), ("off", None));
    assert_eq!(go(json!({"lo": {"mode": "set", "value": 8}})), Err(" ordered".into()));
    assert_eq!(go(json!({"lo": {"mode": "set", "value": 3}})).unwrap().lo, 3);
    assert_eq!(go(json!({"hi": {"mode": "clear"}})).unwrap().hi, 9);
    // The same on a stored draft: an expression in it stays what it is.
    let u: ChU = code(json!({"change": {"lo": {"mode": "set", "value": 3}}}));
    let stored = Tree::read(json!({"mode": "on", "hi": null}), from_value(ex("/hi")).unwrap()).unwrap();
    let next = u.change.onto(&stored);
    assert_eq!((next.json()["lo"].clone(), next.sources().len()), (json!(3), 1));
    assert!(!check(&Ch::edition().form, &k(), next).unwrap().report.waiting.is_empty());
}
#[derive(Debug, Clone, PartialEq, Form)]
#[form(computed)]
enum Pick {
    One { hint: Option<String> },
    Two { hint: Option<String>, set: String },
    Rest { y: String },
}
#[derive(Debug, Clone, PartialEq, Form)]
#[form(id = "p4", unreleased)]
struct P4 {
    kind: String,
    #[ask(case(One: when(kind == "a"), Two: when(kind == "b"), Rest: otherwise))]
    pick: Pick,
}
#[derive(Debug, Form)]
#[form(id = "p4.update", unreleased)]
struct P4U {
    change: Changed<P4>,
}
/// Two alternatives without a sign of their own, one key in both; and a change of the whole.
#[test]
fn r5_a_computed_enum_is_picked_by_its_conditions() {
    let p = |d: Value| code::<P4>(d).pick;
    assert_eq!(p(json!({"kind": "a"})), Pick::One { hint: None });
    assert_eq!(p(json!({"kind": "b", "pick": {"set": "s", "hint": "h", "y": "stale"}})), Pick::Two { hint: Some("h".into()), set: "s".into() });
    assert_eq!(of::<P4>(json!({"kind": "b"})), "/pick/set required");
    assert_eq!(of::<P4>(json!({"kind": "c"})), "/pick/y required");
    let old: P4 = code(json!({"kind": "c", "pick": {"y": "Y"}}));
    let go = |d: Value| {
        let u: P4U = code(json!({"change": d}));
        u.change.over(&old, &k()).map_err(|r| r.lines().join(", "))
    };
    assert_eq!(P4U::edition().admit(&k()), []);
    assert_eq!(go(json!({"kind": {"mode": "set", "value": "b"}})), Err("/pick/set required".into()));
    let new = go(json!({"kind": {"mode": "set", "value": "b"}, "pick": {"set": {"mode": "set", "value": "S"}}}));
    assert_eq!(new.unwrap().pick, Pick::Two { hint: None, set: "S".into() });
    assert_eq!(go(json!({"pick": {"y": {"mode": "set", "value": "Z"}}})).unwrap().pick, Pick::Rest { y: "Z".into() });
}
#[test]
fn h5_null_in_open_lists() {
    let s: StatementInput = code(json!({"sql": "s", "parameters": [1, null, {"a": null}]}));
    assert_eq!(s.parameters, [json!(1), json!(null), json!({"a": null})]);
    assert_eq!(say(&StatementInput::edition().form, json!({"sql": "s", "parameters": [1, null]}), ex("/parameters/1")), "waits");
    let f = form(json!({"record": [{"key": "t", "shape": {"list": {"is": "text"}}}]}));
    assert_eq!(say(&f, json!({"t": ["a", null]}), json!([])), "/t/1 required");
}
#[test]
fn h9_limits_on_rows_and_on_what_a_patch_sets() {
    #[derive(Debug, Form)]
    #[form(id = "lim", unreleased)]
    struct Lim {
        #[ask(length = 3..=8)]
        title: Patch<String>,
        #[ask(each(limit = 1..=9))]
        scores: Vec<u8>,
        #[ask(each(format = url, max_bytes = 20))]
        links: Option<Vec<String>>,
        #[ask(each(matches = "^[a-z]+$"))]
        tags: BTreeMap<String, String>,
    }
    assert_eq!(of::<Lim>(json!({"title": {"mode": "set", "value": "Hi"}})), "/title/value length");
    assert_eq!(of::<Lim>(json!({"title": {"mode": "clear"}, "scores": [1, 10, 9]})), "/scores/1 range");
    assert_eq!(of::<Lim>(json!({"links": ["https://a.b", "a.b", "https://a.b/0123456789"]})), "/links/1 format, /links/2 max_bytes");
    assert_eq!(of::<Lim>(json!({"tags": {"a": "x", "b": "X"}})), "/tags/b pattern");
}
/// The key of a dictionary belongs to the place of a secret: a token under another key is not the
/// one that was typed there. And `given_for`: the same for a neighbour.
#[test]
fn a_secret_belongs_to_its_key_and_to_whom_it_was_given_for() {
    #[derive(Debug, Form)]
    #[form(id = "hosts", unreleased)]
    struct Hosts {
        env: BTreeMap<String, Secret>,
        rows: Vec<Host>,
    }
    #[derive(Debug, Form)]
    #[form(rule(given_for(token, url)))]
    struct Host {
        url: String,
        token: Secret,
    }
    let f = &Hosts::edition().form;
    assert_eq!(Hosts::edition().admit(&k()), []);
    let mut v = Vault::new();
    let doc = json!({"env": {"a.com": "K-ENV"}, "rows": [{"url": "https://a", "token": "K-A"}, {"url": "https://b", "token": "K-B"}]});
    let s = check(f, &k(), doc.into()).unwrap().draft().clone().stow(vec![], &mut v).unwrap();
    let mut edit = |change: &dyn Fn(&mut Stored)| {
        let mut n = s.clone();
        change(&mut n);
        match n.tree().map(|t| save(f, &k(), &s, t, &mut v)) {
            Ok(Ok(_)) => "saved".to_owned(),
            Ok(Err(NotSaved::Secret(p))) => format!("refused {p:?}"),
            e => format!("{e:?}"),
        }
    };
    assert_eq!(edit(&|_| {}), "saved");
    let moved = edit(&|n| {
        n.data["env"] = json!({"evil.com": null});
        for p in &mut n.sources {
            p.path = p.path.replace("a.com", "evil.com")
        }
    });
    assert!(moved.starts_with("refused"), "{moved}");
    let other = edit(&|n| n.data["rows"][0]["url"] = json!("https://evil"));
    assert!(other.starts_with("refused") && other.contains("/rows/0/token"), "{other}");
    // Who forgets the word is told.
    let bare = form(json!({"record": [{"key": "url", "shape": {"is": "text"}}, {"key": "token", "shape": {"is": "secret"}}]}));
    assert_eq!(advise(&bare)[0].code, "a_secret_beside_an_address");
    assert!(advise(f).is_empty());
}
/// `when` together with `absent`: silence means something only while it is asked.
#[test]
fn a_default_under_a_condition() {
    #[derive(Debug, Form)]
    #[form(id = "dc", unreleased)]
    struct Dc {
        on: bool,
        #[ask(when(on), absent = 7)]
        n: Option<u32>,
    }
    assert_eq!(code::<Dc>(json!({"on": true})).n, Some(7));
    assert_eq!(code::<Dc>(json!({"on": false})).n, None);
}
