//! Question 2: `cargo test -p demo --test q2 -- --nocapture`
//! (a) the 48 behaviours of main (`arena/r2/attack-main.md` §2), one row each: S the same, D another
//! answer on purpose, W silently wrong, I cannot be said. A row that is S, D or W runs; if it does
//! not behave as its letter says, the test fails. (b) the 29 hostile documents of the judge.
#![allow(dead_code)]
use chrono::{DateTime, FixedOffset, NaiveDate};
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;

fn ex(p: &str) -> Value { json!([{"kind": "expression", "path": p, "text": "$x"}]) }
fn rf(p: &str) -> Value { json!([{"kind": "reference", "path": p, "node": "a", "output": "/x"}]) }
#[derive(Form, Debug)] pub struct Recip { kind: String, #[ask(when(kind == "email".to_owned()), must)] address: Option<String> }
#[derive(Form, Debug)] #[form(id = "send", unreleased)] pub struct Send { to: Vec<Recip> }
#[derive(Form, Debug)] pub struct One { to: Vec<Recip> }
#[derive(Form, Debug)] #[form(id = "batch", unreleased)] pub struct Batch { sends: Vec<One> }
#[derive(Form, Debug)] pub struct Options { cached: Option<bool>, #[ask(must)] cache_key: Option<String>, #[ask(must)] token: Option<Secret> }
#[derive(Form, Debug)] #[form(id = "request", unreleased)] pub struct Request { model: String, #[ask(within(token: when(model != "local".to_owned()), cache_key: when(model == "deep".to_owned())))] options: Options }
#[derive(Form, Debug)] pub struct Message { text: String, #[ask(must)] subject: Option<String> }
#[derive(Form, Debug)] #[form(id = "campaign", unreleased)] pub struct Campaign { format: String, #[ask(within(subject: when(format == "email".to_owned())))] messages: Vec<Message> }
#[derive(Form, Debug)] #[form(id = "mail", unreleased, rule(exactly_one(file, url)))] pub struct Mail { kind: String, subject: Option<String>, #[ask(key = "text")] body: Option<String>, file: Option<String>, url: Option<String> }
#[derive(Form, Debug)] #[form(id = "need", unreleased)] pub struct NeedUser { token: Option<Secret>, #[ask(when(token.given()), must)] user: Option<String> }
#[derive(Form, Debug)] #[form(id = "pat", unreleased)] pub struct Pat { #[ask(label = "Title", example = "Fix login")] title: Patch<String>, estimate: Patch<u8> }
#[derive(Form, Debug)] #[form(id = "rem", unreleased)] pub struct Reminder { due: NaiveDate, remind: DateTime<FixedOffset>, holidays: Vec<NaiveDate>, total: Decimal }
#[derive(Form, Debug)] #[form(id = "app", unreleased)] pub struct App { #[ask(accept("application/pdf", "image/*"), max_size = 8)] resume: File }
#[derive(Form, Debug)] #[form(id = "multi", unreleased)] pub struct Multi { #[ask(length = 0..=2)] colors: Vec<Color> }
#[derive(Form, Debug, Clone, Copy, PartialEq)] pub enum Color { Red, Blue }
#[derive(Form, Debug)] #[form(id = "js", unreleased)] pub struct Js { json: Value, title: String, n: Option<u32>, big: Option<i64> }
#[derive(Form, Debug)] #[form(id = "hid", unreleased)] pub struct HidO { kind: String, #[ask(when(kind == "email".to_owned()))] n: Option<u32> }
#[derive(Form, Debug)] #[form(id = "lit", unreleased)] pub struct Lit_ { #[ask(fixed)] sql: String, parameters: Vec<Value>, #[ask(fixed)] body: BTreeMap<String, Value> }
#[derive(Form, Debug)] pub struct Row { sku: String, count: u8 }
#[derive(Form, Debug)] #[form(id = "order", unreleased)] pub struct Order { title: String, urgent: bool, rows: Vec<Row>, note: Option<Value> }
#[derive(Form, Debug)] pub enum Auth { None, Basic { user: String, password: Secret } }
#[derive(Form, Debug)] pub struct Proxy { url: Option<String>, token: Option<Secret> }
#[derive(Form, Debug)] #[form(id = "conn", unreleased)] pub struct Conn { host: String, extra: Option<Value>, password: Option<Secret>, proxy: Option<Proxy>, auth: Option<Auth> }
#[derive(Form, Debug)] #[form(id = "sql", unreleased)] pub struct Sql { parameters: Vec<Value> }
#[derive(Form, Debug)] #[form(id = "opt", unreleased)] pub struct OptC { on: bool, #[ask(when(on), must)] why: Option<String> }
#[derive(Form, Debug)] #[form(id = "root", unreleased)] pub struct Root_(pub Value);
#[derive(Form, Debug)] #[form(id = "root64", unreleased)] pub struct Root64(pub i64);

#[derive(Form, Debug)] #[form(id = "aon", unreleased, rule(at_least_one(title, body)))] pub struct AnyPatch { title: Patch<String>, body: Patch<String> }
#[derive(Form, Debug)] #[form(id = "formats", unreleased)] pub struct Formats {
    #[ask(format = time)] t: String, #[ask(format = uuid)] u: String, #[ask(format = int64)] i: String,
    #[ask(format = url)] l: String, #[ask(format = email)] e: String, #[ask(format = iso_duration)] d: String,
    #[ask(max_bytes = 4)] b: String,
}
#[derive(Form, Debug)] #[form(id = "scores", unreleased)] pub struct Scores { #[ask(each(limit = 1..=9))] scores: Vec<u8> }
#[derive(Form, Debug)] #[form(id = "title", unreleased)] pub struct Title { #[ask(length = 3..=8)] title: Patch<String> }
#[derive(Form, Debug)] #[form(id = "cnt", unreleased, rule(at_least_one(body, url)), rule(at_most_one(url, file)))] pub struct Cnt { #[ask(key = "text")] body: Option<String>, url: Option<String>, file: Option<String> }
#[derive(Form, Debug)] pub struct Opts { cached: Option<bool>, token: Option<String>, #[ask(when(cached), must)] why: Option<String> }
#[derive(Form, Debug)] #[form(id = "outer", unreleased)] pub struct OuterO { model: String, #[ask(within(token: when(model == "deep")))] options: Option<Opts> }
#[derive(Form, Debug)] #[form(id = "shown", unreleased)] pub struct Shown7 { model: String, #[ask(must(model != "local"))] token: Option<Secret> }
#[derive(Form, Debug)] #[form(id = "n5", unreleased)] pub struct N5 { n: Option<u32>, #[ask(when(n > 5), must)] why: Option<String> }
#[derive(Form, Debug)] #[form(id = "unit", unreleased)] pub struct Nothing(pub ());

fn go(f: &Form, d: Value, s: Value) -> (String, Option<Tree>) {
    let t = match Tree::read(d, from_value(s).unwrap()) {
        Ok(t) => t,
        Err(e) => return (format!("unreadable: {e}"), None),
    };
    match check(f, &Kinds::core(), t) {
        Err(r) => (r.lines().join(", "), None),
        Ok(v) => {
            let aside = v.report.aside.iter().map(|a| format!(" aside {a}")).collect::<String>();
            let waits = if v.report.waiting.is_empty() { "ok" } else { "waits" };
            (format!("{waits}{aside}"), v.ready().ok().map(|r| r.tree().clone()))
        }
    }
}
fn at<T: Rooted>(d: Value, s: Value) -> String {
    assert_eq!(T::edition().admit(&Kinds::core()), [], "{}", T::ID);
    go(&T::edition().form, d, s).0
}
fn is<T: Rooted>(d: Value) -> String {
    at::<T>(d, json!([]))
}
fn code<T: Rooted>(d: Value) -> T {
    T::take(go(&T::edition().form, d, json!([])).1).unwrap()
}
/// The answer that arrives in the run.
fn late<T: Rooted>(d: Value, p: &str, v: Value) -> Result<T, String> {
    let (f, k) = (&T::edition().form, Kinds::core());
    let valid = check(f, &k, Tree::read(d, from_value(ex(p)).unwrap()).unwrap()).unwrap();
    let r = settle(f, &k, &valid, &BTreeMap::from([(p.to_owned(), v)]), &|_, _| Err(String::new()));
    r.map(|r| r.take().unwrap()).map_err(|r| r.lines().join(", "))
}
macro_rules! eq { ($($a:expr => $b:expr),+ $(,)?) => { { $( let a = $a; if a != $b { return Err(format!("{a:?} is not {:?}", $b)) } )+ Ok(()) } } }
type Run = fn() -> Result<(), String>;
#[rustfmt::skip]
fn rows() -> Vec<(u8, char, &'static str, Run)> {
    let no: Run = || Ok(());
    vec![
    (1, 'S', "a condition reads its own row", || eq!(is::<Send>(json!({"to": [{"kind": "phone"}, {"kind": "email"}, {"kind": "email", "address": "a@b"}]})) => "/to/1/address required")),
    (2, 'S', "a row in a row", || eq!(is::<Batch>(json!({"sends": [{"to": [{"kind": "phone"}, {"kind": "email"}]}, {"to": [{"kind": "email"}]}]})) => "/sends/0/to/1/address required, /sends/1/to/0/address required")),
    (3, 'S', "one row waits, the other is judged", || eq!(at::<Send>(json!({"to": [{"kind": null}, {"kind": "email"}]}), ex("/to/0/kind")) => "/to/1/address required")),
    (4, 'S', "an outer record puts conditions on a nested struct", || eq!(
        is::<Request>(json!({"model": "local", "options": {}})) => "ok",
        is::<Request>(json!({"model": "deep", "options": {}})) => "/options/cache_key required, /options/token required",
        is::<Request>(json!({"model": "local", "options": {"token": "S"}})) => "ok aside /options/token")),
    (5, 'S', "the same for an optional struct; left out: nothing is asked", || eq!(
        is::<OuterO>(json!({"model": "deep"})) => "ok",
        is::<OuterO>(json!({"model": "deep", "options": {"cached": true}})) => "/options/why required",
        is::<OuterO>(json!({"model": "local", "options": {"token": "T"}})) => "ok aside /options/token")),
    (6, 'S', "every row reads the record around the list", || eq!(is::<Campaign>(json!({"format": "email", "messages": [{"text": "a"}, {"text": "b", "subject": "B"}]})) => "/messages/0/subject required")),
    (7, 'S', "required under a condition, shown always", || eq!(
        is::<Shown7>(json!({"model": "deep"})) => "/token required",
        is::<Shown7>(json!({"model": "local", "token": "T"})) => "ok", is::<Shown7>(json!({"model": "local"})) => "ok")),
    (8, 'S', "an optional bool or option decides", || eq!(is::<Opts8>(json!({"b": true})) => "/x required", is::<Opts8>(json!({"c": "blue"})) => "/y required", is::<Opts8>(json!({})) => "ok")),
    (9, 'S', "n > 5", || eq!(is::<N5>(json!({"n": 6})) => "/why required", is::<N5>(json!({"n": 5})) => "ok", is::<N5>(json!({})) => "ok")),
    (10, 'S', "at_least_one counts `\"\"` as nothing", || eq!(is::<Cnt>(json!({"text": "", "url": ""})) => " at_least_one")),
    (11, 'S', "exactly_one", || eq!(is::<Mail>(json!({"kind": "a", "file": "f", "url": "u"})) => " exactly_one", is::<Mail>(json!({"kind": "a"})) => " exactly_one", is::<Mail>(json!({"kind": "a", "file": "f", "url": ""})) => "ok")),
    (12, 'I', "at_most_one is there; `rule(C, message)` with own words is not", || eq!(is::<Cnt>(json!({"url": "a", "file": "b"})) => " at_most_one")),
    (13, 'S', "at_least_one is decided although `/url` is computed", || eq!(at::<Cnt>(json!({"text": "x", "url": null}), ex("/url")) => "waits", at::<Cnt>(json!({"url": null}), ex("/url")) => "waits",
        late::<Cnt>(json!({"url": null}), "/url", json!("")).map(|_| ()) => Err::<(), _>(" at_least_one".to_owned()))),
    (14, 'S', "a rule names a field with another key", || eq!(is::<Cnt>(json!({"text": "x"})) => "ok", is::<Cnt>(json!({"body": "x"})) => "/body unknown_field,  at_least_one")),
    (15, 'S', "required when a secret is given", || eq!(is::<NeedUser>(json!({"token": "S"})) => "/user required", is::<NeedUser>(json!({})) => "ok")),
    (16, 'D', "`null` for a patch: main refuses, here it keeps", || eq!(is::<Pat>(json!({"title": null})) => "ok", code::<Pat>(json!({"title": null})).title => Patch::<String>::Keep)),
    (17, 'S', "an expression that gives null never clears", || eq!(late::<Pat>(json!({"title": null}), "/title", json!(null)).unwrap().title => Patch::<String>::Keep)),
    (18, 'S', "clearing alone is a change", || eq!(is::<AnyPatch>(json!({"title": {"mode": "clear"}})) => "ok", is::<AnyPatch>(json!({})) => " at_least_one", is::<AnyPatch>(json!({"title": {"mode": "keep"}})) => " at_least_one")),
    (19, 'S', "length on a patch holds for the new value", || eq!(is::<Title>(json!({"title": {"mode": "set", "value": "Hi"}})) => "/title/value length", is::<Title>(json!({"title": {"mode": "clear"}})) => "ok")),
    (20, 'S', "wrong days, instants, numbers", || eq!(is::<Reminder>(json!({"due": "2026-02-31", "remind": "2026-12-30T12:00:00", "holidays": ["1 January"], "total": "12,5"})) => "/due date, /holidays/0 date, /remind instant, /total decimal")),
    (21, 'S', "right ones go through", || eq!(is::<Reminder>(json!({"due": "2026-12-31", "remind": "2026-12-30T12:00:00+03:00", "holidays": ["2027-01-01"], "total": "12345678901234567.89"})) => "ok")),
    (22, 'S', "formats of text", || eq!(is::<Formats>(json!({"t": "09:30", "u": "67e55044-10b1-426f-9247-bb680e5fe0c8", "i": "9007199254740993", "l": "https://a.b", "e": "a@b.c", "d": "PT1H", "b": "abcd"})) => "ok",
        is::<Formats>(json!({"t": "25:30", "u": "67", "i": "9223372036854775808", "l": "a.b", "e": "a", "d": "1h", "b": "a"})) => "/d format, /e format, /i format, /l format, /t format, /u format")),
    (23, 'S', "a limit on each row, told at the row", || eq!(is::<Scores>(json!({"scores": [1, 10]})) => "/scores/1 range")),
    (24, 'S', "max_bytes", || eq!(is::<Formats>(json!({"t": "09:30", "u": "67e55044-10b1-426f-9247-bb680e5fe0c8", "i": "1", "l": "https://a.b", "e": "a@b.c", "d": "PT1H", "b": "\u{20ac}\u{20ac}"})) => "/b max_bytes")),
    (25, 'S', "a file by link", || eq!(is::<App>(json!({"resume": "https://example.com/two.pdf"})) => "ok")),
    (26, 'S', "a file inside of the document", || eq!(is::<App>(json!({"resume": {"$type": "file", "name": "cv.pdf", "data": "JVBERi0xLjc="}})) => "ok", is::<App>(json!({"resume": {"$type": "file", "name": "cv.pdf", "data": "JVBERi0xLjctMTIz"}})) => "/resume file_size")),
    (27, 'I', "a select with own values beside the options", no),
    (28, 'S', "null in a list of open values", || eq!(is::<Sql>(json!({"parameters": [1, null, {"a": null}]})) => "ok", code::<Sql>(json!({"parameters": [1, null]})).parameters => [json!(1), json!(null)])),
    (29, 'S', "`\"\"` for a required text", || eq!(is::<Js>(json!({"json": 1, "title": ""})) => "/title required", is::<Js>(json!({"json": 1, "title": " "})) => "ok")),
    (30, 'S', "`\"\"` for a required secret", || eq!(is::<Row30>(json!({"key": ""})) => "/key required")),
    (31, 'D', "an absent or empty list: main refuses, here it is `[]` unless `length = 1..`", || eq!(is::<Sql>(json!({})) => "ok", is::<Row31>(json!({"l": []})) => "/l length", is::<Row31>(json!({})) => "/l required")),
    (32, 'S', "a required JSON field holds null", || eq!(is::<Js>(json!({"json": null, "title": "a"})) => "/json required")),
    (33, 'D', "a wrong kind that does not apply: main refuses, here it stands aside and is told", || eq!(is::<HidO>(json!({"kind": "phone", "n": "x"})) => "ok aside /n")),
    (34, 'S', "5.0 is 5; 1e30 and u64::MAX are no i64", || eq!(code::<Js>(json!({"json": 1, "title": "a", "n": 5.0})).n => Some(5), is::<Js>(json!({"json": 1, "title": "a", "big": 1e30})) => "/big wrong_kind", is::<Js>(json!({"json": 1, "title": "a", "big": u64::MAX})) => "/big range")),
    (35, 'I', "an old name is read (stored documents move by `was`; a client that sends the old name is refused)", no),
    (36, 'I', "old and new name both there", no),
    (37, 'I', "another key on the way out", no),
    (38, 'S', "a ban on expressions covers what is below", || eq!(at::<Lit_>(json!({"sql": "s", "parameters": [], "body": {"a": {"b": null}}}), ex("/body/a/b")) => "/body/a/b no_expression")),
    (39, 'S', "the ban lets data of another node through", || eq!(at::<Lit_>(json!({"sql": null, "parameters": [], "body": {}}), rf("/sql")) => "waits", at::<Lit_>(json!({"sql": null, "parameters": [], "body": {}}), ex("/sql")) => "/sql no_expression")),
    (40, 'I', "\"must be an expression\"", no),
    (41, 'S', "all that is wrong is told at once, although a part waits", || eq!(at::<Order>(json!({"title": 5, "urgent": null, "rows": [{"sku": "A", "count": 300}]}), ex("/urgent")) => "/rows/0/count range, /title wrong_kind")),
    (42, 'I', "transformers", no),
    (43, 'S', "secrets, unknown keys, gone alternatives are withheld", || quiet::<Conn>(json!({"host": "db", "password": "s3cret", "proxy": {"url": "u", "token": "s3cret", "user": "s3cret"}, "auth": {"mode": "digest", "value": "s3cret"}}))),
    (44, 'S', "an object where a text belongs is withheld", || quiet::<Conn>(json!({"host": {"token": "s3cret"}, "proxy": "s3cret", "auth": {"mode": ["s3cret"]}}))),
    (45, 'S', "what looks like a program in data is data", || eq!(is::<Conn>(json!({"host": "{{ x }}", "extra": {"$expr": "x"}})) => "ok", code::<Conn>(json!({"host": "{{ x }}", "extra": {"$expr": "x"}})).extra => Some(json!({"$expr": "x"})))),
    (46, 'S', "any JSON, or a scalar, as the whole input", || eq!(is::<Root_>(json!([1, null])) => "ok", is::<Root64>(json!(5)) => "ok", is::<Root64>(json!(u64::MAX)) => " range")),
    (47, 'S', "`()` as an input", || eq!(is::<()>(json!({})) => "ok", is::<()>(json!(null)) => "ok", is::<()>(json!({"a": 1})) => "/a unknown_field")),
    (48, 'I', "external tagging: `{\"basic\": {..}}`", no),
    ]
}
#[derive(Form, Debug)] #[form(id = "o8", unreleased)] pub struct Opts8 { b: Option<bool>, c: Option<Color>, #[ask(when(b), must)] x: Option<String>, #[ask(when(c == Color::Blue), must)] y: Option<String> }
#[derive(Form, Debug)] #[form(id = "r30", unreleased)] pub struct Row30 { key: Secret }
#[derive(Form, Debug)] #[form(id = "r31", unreleased)] pub struct Row31 { #[ask(must, length = 1..)] l: Vec<String> }
/// Refused, and neither the finding nor the draft nor what is stored shows the secret.
fn quiet<T: Rooted>(d: Value) -> Result<(), String> {
    let Err(r) = check(&T::edition().form, &Kinds::core(), d.into()) else {
        return Err("it is not refused".into());
    };
    let stored = r.draft.clone().stow(vec![], &mut Vault::new()).map_err(|e| format!("{e:?}"))?;
    let shown = format!("{r:?} {}", stored.to_json());
    if shown.contains("s3cret") { Err(shown) } else { Ok(()) }
}
#[test]
fn q2_the_48_behaviours() {
    let (mut n, mut bad) = (BTreeMap::<char, usize>::new(), vec![]);
    for (i, letter, what, run) in rows() {
        let r = run();
        println!("{i:2} {letter} {what}{}", r.as_ref().map(|_| String::new()).unwrap_or_else(|e| format!("  <-- NOT SO: {e}")));
        *n.entry(letter).or_default() += 1;
        bad.extend(r.err().map(|_| i))
    }
    println!("{n:?}");
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!((n[&'S'], n[&'D'], n.get(&'W'), n[&'I']), (37, 3, None, 8));
}

/// The 29 of `/tmp/judge2/new/host.py`: path tricks, twice the same place, sources above sources,
/// results that bring markers. What each one says is in `hostile.txt`; none may panic or show `SEC-`.
#[test]
fn q2_the_29_hostile_documents() {
    let row = json!({"record": [{"key": "a", "shape": {"is": "text"}}, {"key": "n", "absent": {"means": 3}, "shape": {"is": "int", "checks": [{"id": "range", "args": {"min": 0, "max": 10}}]}}]});
    let f = Form::from_json(&json!({"record": [
        {"key": "name", "shape": {"is": "text"}}, {"key": "rows", "absent": {"means": []}, "shape": {"list": row}},
        {"key": "any", "absent": "nothing", "shape": {"is": "open"}},
        {"key": "g", "shape": {"record": [{"key": "x", "shape": {"is": "text"}}, {"key": "s", "absent": "nothing", "shape": {"is": "secret"}}]}},
        {"key": "m", "absent": {"means": {}}, "shape": {"map": {"is": "text"}}}, {"key": "db", "absent": "nothing", "shape": {"use": "x.db"}}]}))
    .unwrap().freeze(&Kinds::core()).unwrap();
    let base = |k: &str, v: Value| {
        let mut d = json!({"name": "n", "rows": [{"a": "r0"}, {"a": "r1"}], "any": {"k": [1, {"z": 1}]}, "g": {"x": "x"}});
        if !k.is_empty() { d[k] = v }
        d
    };
    let e = |ps: &[&str]| json!(ps.iter().map(|p| json!({"kind": "expression", "path": p, "text": "$x"})).collect::<Vec<_>>());
    let null = || json!(null);
    #[rustfmt::skip]
    let all: Vec<(&str, Value, Value, Value)> = vec![
        ("none", base("", null()), json!([]), json!({})),
        ("same path twice", base("name", null()), e(&["/name", "/name"]), json!({"/name": "v"})),
        ("a source above a source, both null", base("g", null()), e(&["/g", "/g/x"]), json!({"/g": {"x": "R"}, "/g/x": "R2"})),
        ("a source above a source, g is there", base("g", json!({"x": null})), e(&["/g", "/g/x"]), json!({"/g": {"x": "R"}, "/g/x": "R2"})),
        ("above inside open", base("any", json!({"k": null})), e(&["/any/k", "/any/k/0"]), json!({"/any/k": [1], "/any/k/0": 2})),
        ("source on the root", null(), e(&[""]), json!({"": base("", null())})),
        ("source on the root over data", base("", null()), e(&[""]), json!({"": base("", null())})),
        ("source where a value stands", base("", null()), e(&["/name"]), json!({"/name": "other"})),
        ("row 7 of 2", base("", null()), e(&["/rows/7/a"]), json!({"/rows/7/a": "v"})),
        ("row 2 of 2", base("", null()), e(&["/rows/2"]), json!({"/rows/2": {"a": "v"}})),
        ("row 00", base("rows", json!([{"a": null}])), e(&["/rows/00/a"]), json!({"/rows/00/a": "v"})),
        ("row +0", base("rows", json!([{"a": null}])), e(&["/rows/+0/a"]), json!({"/rows/+0/a": "v"})),
        ("row 0 and 00", base("rows", json!([{"a": null}])), e(&["/rows/0/a", "/rows/00/a"]), json!({"/rows/0/a": "v", "/rows/00/a": "w"})),
        ("row -", base("", null()), e(&["/rows/-"]), json!({"/rows/-": {"a": "v"}})),
        ("no leading slash", base("name", null()), e(&["name"]), json!({"name": "v"})),
        ("bad escape ~2", base("m", json!({"~2": null})), e(&["/m/~2"]), json!({"/m/~2": "v"})),
        ("key with a slash", base("m", json!({"a/b": null})), e(&["/m/a~1b"]), json!({"/m/a~1b": "v"})),
        ("empty key", base("m", json!({"": null})), e(&["/m/"]), json!({"/m/": "v"})),
        ("unknown place", base("", null()), e(&["/nope"]), json!({"/nope": "v"})),
        ("unknown kind of source", base("name", null()), json!([{"kind": "wormhole", "path": "/name", "text": "$x"}]), json!({})),
        ("a source with a foreign key", base("name", null()), json!([{"kind": "expression", "path": "/name", "text": "$x", "evil": 1}]), json!({"/name": "v"})),
        ("expression at a secret", base("g", json!({"x": "x", "s": null})), e(&["/g/s"]), json!({"/g/s": "SEC"})),
        ("result: a held marker", base("g", null()), e(&["/g"]), json!({"/g": {"x": "x", "s": {"held": "s1"}}})),
        ("result: a secret text", base("g", null()), e(&["/g"]), json!({"/g": {"x": "x", "s": "SEC-1"}})),
        ("result: $expr in open", base("any", null()), e(&["/any"]), json!({"/any": {"$expr": "$y", "kind": "expression"}})),
        ("result for a place that nobody asked", base("name", null()), e(&["/name"]), json!({"/name": "v", "/rows/0/a": "HACK"})),
        ("result: a use", base("db", null()), e(&["/db"]), json!({"/db": "other-db"})),
        ("use at a text", base("name", null()), json!([{"kind": "use", "path": "/name", "id": "d", "of": "x.db"}]), json!({})),
        ("secret text at an unknown key", base("tokn", json!("SEC-lost")), json!([]), json!({})),
    ];
    assert_eq!(all.len(), 29);
    let k = Kinds::core();
    let mut out = String::new();
    for (name, d, s, results) in all {
        let say = || -> String {
            let sources: Vec<Placed> = match from_value(s) { Ok(s) => s, Err(e) => return format!("unreadable: {e}") };
            let t = match Tree::read(d, sources) { Ok(t) => t, Err(e) => return format!("unreadable: {e}") };
            let v = match check(&f, &k, t) { Ok(v) => v, Err(r) => {
                assert!(!format!("{r:?}").contains("SEC-"), "{name}");
                return format!("refused {}", r.lines().join(", "));
            } };
            let stored = v.draft().clone().stow(vec![], &mut Vault::new()).unwrap();
            assert!(!stored.to_json().to_string().contains("SEC-"), "{name}");
            match settle(&f, &k, &v, &from_value(results).unwrap(), &|_, _| Err("late".into())) {
                Err(r) => { assert!(!format!("{r:?}").contains("SEC-"), "{name}"); format!("in the run refused {}", r.lines().join(", ")) }
                Ok(r) => { assert!(!format!("{r:?}").contains("SEC-"), "{name}"); format!("runs with {}", r.tree().json()) }
            }
        };
        out += &format!("{name}: {}\n", say())
    }
    println!("{out}");
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hostile.txt");
    if std::env::var("CASES").is_ok() { std::fs::write(file, &out).unwrap() }
    assert_eq!(std::fs::read_to_string(file).unwrap_or_default(), out);
}
