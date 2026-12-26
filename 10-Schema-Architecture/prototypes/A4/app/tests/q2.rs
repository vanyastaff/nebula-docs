#![allow(dead_code)]
//! Question 2 of the final: the 48 behaviours of main (`arena/r2/attack-main.md`, section 2) and the hostile documents.
//! `cargo test -p app --test q2 -- --nocapture`. A mark is computed: S = the answer of main; D = another one, and the reason stands in the row; I = cannot be said here,
//! and the row says what is missing; W = anything else. The answer of main is written down from that section and from its tests.
use form::{Draft, File, Form, Instant, Known, Node, Patch, Ref, Report, Secret, Talk, Use, check, check_shape, form};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

fn said<T>(r: &Report<T>) -> String { let l: Vec<_> = r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect(); if l.is_empty() { "ok".into() } else { l.join(", ") } }
fn of<T: Form>(d: Value) -> String { said(&check::<T>(Draft::new(d))) }
fn with<T: Form>(d: Value, at: &str) -> String { said(&check::<T>(Draft::new(d).expression(at, "$x"))) }
fn got<T: Form + std::fmt::Debug>(d: Value) -> String { let r = check::<T>(Draft::new(d)); match r.valid { Some(v) => format!("{:?}", v.ready().map(|r| r.take().unwrap()).map_err(|_| "waits")), None => said(&r) } }
fn run<T: Form + std::fmt::Debug>(d: Value, at: &str, v: Value) -> String { let r = check::<T>(Draft::new(d).expression(at, "$x")).valid.unwrap().fill(&[(at.to_owned(), v)].into()); match r.valid { Some(v) => format!("{:?}", v.ready().map(|r| r.take().unwrap()).map_err(|_| "waits")), None => r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>().join(", ") } }

#[form] #[derive(Debug, Clone, Copy)] enum By { Mail, Chat }
#[form] #[derive(Debug)] struct Row { by: By, #[when(by is By::Mail)] address: Option<String> }
#[form] #[derive(Debug)] struct Rows { rows: Vec<Row> }
#[form] #[derive(Debug)] struct Send { to: Vec<Row> }
#[form] #[derive(Debug)] struct Sends { sends: Vec<Send> }
#[form(by(kind: By))] #[derive(Debug)] struct Inner { #[when(kind is By::Mail)] host: Option<String> }
#[form] #[derive(Debug)] struct Nested { kind: By, options: Inner }
#[form] #[derive(Debug)] struct NestedMay { kind: By, options: Option<Inner> }
#[form(by(channel: By))] #[derive(Debug)] struct Person { #[when(channel is By::Mail)] mail: Option<String> }
#[form] #[derive(Debug)] struct Campaign { channel: By, people: Vec<Person> }
#[form(by(login: bool))] #[derive(Debug)] enum TokenOf { #[when(login)] Needed { token: String }, Free { token: Option<String> } }
#[form] #[derive(Debug)] struct Shown { login: bool, #[cases] token: TokenOf }
#[form] #[derive(Debug)] struct MayBe { on: Option<bool>, by: Option<By>, #[when(on && by is By::Mail)] x: Option<String> }
#[form] #[derive(Debug)] struct More { n: u32, #[when(n > 5)] why: Option<String> }
#[form(at_least_one(url, path))] #[derive(Debug)] struct One { url: Option<String>, path: Option<String> }
#[form(at_least_one(url, path), at_most_one(url, path))] #[derive(Debug)] struct Exactly { url: Option<String>, path: Option<String> }
#[form(at_most_one(url, path))] #[derive(Debug)] struct Most { url: Option<String>, path: Option<String> }
#[form(at_least_one(body, file))] #[derive(Debug)] struct Renamed { #[ask(key = "text")] body: Option<String>, file: Option<String> }
#[form] #[derive(Debug)] struct Proxy { password: Option<Secret>, #[when(given(password))] user: Option<String> }
#[form(at_least_one(title, estimate))] #[derive(Debug)] struct Edit { #[ask(length = 3..=8)] title: Patch<String>, estimate: Patch<u8> }
#[form] #[derive(Debug)] struct Times { day: Option<form::Date>, at: Option<Instant>, sum: Option<form::Decimal> }
#[form] #[derive(Debug)] struct Formats { #[ask(format = "time")] time: Option<String>, #[ask(format = "uuid")] id: Option<String>, #[ask(format = "int64")] big: Option<String>, #[ask(format = "url")] url: Option<String>, #[ask(format = "email")] mail: Option<String>, #[ask(format = "duration")] wait: Option<String> }
#[form] #[derive(Debug)] struct Scores { #[ask(each(range = 1..=9))] scores: Vec<u32> }
#[form] #[derive(Debug)] struct Bytes { #[ask(max_bytes = 4)] key: String }
#[form] #[derive(Debug)] struct Doc { file: File }
#[form] #[derive(Debug)] struct Open { list: Vec<Value> }
#[form] #[derive(Debug)] struct Texts { name: String }
#[form] #[derive(Debug)] struct Keys { key: Secret }
#[form] #[derive(Debug)] struct Json1 { any: Value }
#[form] #[derive(Debug)] struct Small { n: i64 }
#[form] #[derive(Debug)] struct Old { #[ask(also("titel"))] title: String }
#[form] #[derive(Debug)] struct Shut { #[ask(literal)] options: Texts }
#[form] #[derive(Debug)] struct Three { title: String, #[ask(range = 0..=9)] count: u32, urgent: bool }
#[form] #[derive(Debug)] enum Login { Token { token: Secret }, Basic { user: String, password: Secret } }
#[form] #[derive(Debug)] struct Conn { host: String, login: Login }
#[form(outer)] #[derive(Debug)] enum Outer { Json { data: Value }, Text { text: String } }
#[form] #[derive(Debug)] struct Http { db: Option<Use<app::forms::mixed::Database>>, name: String }

struct T(Vec<(u8, &'static str, &'static str, String, char)>);
impl T {
    /// `why`: empty, or `D: reason`, or `I: what is missing`.
    fn row(&mut self, n: u8, what: &'static str, main: &str, here: impl Into<String>, why: &'static str) {
        let here = here.into();
        let m = if why.starts_with("I:") { 'I' } else if here == main { 'S' } else if why.starts_with("D:") { 'D' } else { 'W' };
        assert!(!(why.starts_with("D:") && m == 'S'), "row {n} is the same and says it is not");
        println!("{m} {n:>2} {what}{}", match m { 'S' => String::new(), _ => format!(" | main: {main} | here: {here} | {why}") });
        self.0.push((n, what, why, here, m));
    }
}
#[test]
fn q2_the_48_behaviours_of_main() {
    let mut t = T(vec![]);
    t.row(1, "a condition reads its own row", "/rows/0/address required", of::<Rows>(json!({"rows": [{"by": "mail"}, {"by": "chat"}]})), "");
    t.row(2, "a row in a row", "/sends/0/to/1/address required, /sends/1/to/0/address required", of::<Sends>(json!({"sends": [{"to": [{"by": "chat"}, {"by": "mail"}]}, {"to": [{"by": "mail"}]}]})), "");
    t.row(3, "one row waits, the other is judged", "/rows/1/address required", with::<Rows>(json!({"rows": [{"by": null}, {"by": "mail"}]}), "/rows/0/by"), "");
    t.row(4, "an outer record puts a condition on a nested struct", "/options/host required", of::<Nested>(json!({"kind": "mail", "options": {}})), "");
    t.row(5, "the same when the struct is optional; left out: nothing is asked", "ok; /options/host required", format!("{}; {}", of::<NestedMay>(json!({"kind": "mail"})), of::<NestedMay>(json!({"kind": "mail", "options": {}}))), "");
    t.row(6, "every row reads the record around the list", "/people/1/mail required", of::<Campaign>(json!({"channel": "mail", "people": [{"mail": "a"}, {}]})), "");
    t.row(7, "required under a condition, always shown", "/token required; ok; ok", format!("{}; {}; {}", of::<Shown>(json!({"login": true})), of::<Shown>(json!({"login": false})), if check::<Shown>(Draft::new(json!({"login": false, "token": "t"}))).aside.is_empty() { "ok" } else { "aside" }), "");
    t.row(8, "conditions on Option<bool>, Option<Enum>", "ok; ok; /x required", format!("{}; {}; {}", of::<MayBe>(json!({})), of::<MayBe>(json!({"on": false, "by": "mail"})), of::<MayBe>(json!({"on": true, "by": "mail"}))), "");
    t.row(9, "n > 5", "ok; /why required", format!("{}; {}", of::<More>(json!({"n": 5})), of::<More>(json!({"n": 6}))), "");
    t.row(10, "at_least_one counts `\"\"` as nothing", " at_least_one", of::<One>(json!({"url": ""})), "");
    t.row(11, "exactly one", "refused; ok; refused", [json!({}), json!({"url": "a"}), json!({"url": "a", "path": "b"})].map(|d| if of::<Exactly>(d) == "ok" { "ok" } else { "refused" }).join("; "), "");
    let own = { let r = check::<Most>(Draft::new(json!({"url": "a", "path": "b"}))); Talk::english().with(&[("at_most_one", "A link or a path, not both.")]).say(&r.notes[0]) };
    t.row(12, "at_most_one; an own rule; an own message on one use of a rule", "refused, and the message of this use", format!("{}, and the message of the word: {own}", if of::<Most>(json!({"url": "a", "path": "b"})) == "ok" { "ok" } else { "refused" }), "I: `at_most_one` and own rules are there (`round3.rs: g1`), a message belongs to the word and not to one use of it");
    t.row(13, "at_least_one is decided although one name is computed", "ok; ok", format!("{}; {}", with::<One>(json!({"url": null, "path": "p"}), "/url"), with::<One>(json!({"url": null}), "/url")), "");
    t.row(14, "a rule names a field with another key", " at_least_one; ok", format!("{}; {}", of::<Renamed>(json!({})), of::<Renamed>(json!({"text": "t"}))), "");
    t.row(15, "required when a secret is given", "ok; /user required", format!("{}; {}", of::<Proxy>(json!({})), of::<Proxy>(json!({"password": "p"}))), "");
    t.row(16, "`null` is no answer to an update", "refused", if of::<Edit>(json!({"title": null})).contains("/title wrong_kind") { "refused" } else { "taken" }, "");
    t.row(17, "an expression that gives null never clears", "/title/value required", run::<Edit>(json!({"title": {"mode": "set", "value": null}}), "/title/value", Value::Null), "");
    t.row(18, "clearing alone is a change", "Ok(Edit { title: Clear, estimate: Keep })", got::<Edit>(json!({"title": {"mode": "clear"}})), "");
    t.row(19, "a length on an update holds for the new value", "/title/value length", of::<Edit>(json!({"title": {"mode": "set", "value": "ab"}})), "");
    t.row(20, "wrong days, moments, decimals at their address", "/day, /at, /sum", { let r = check::<Times>(Draft::new(json!({"day": "2026-02-31", "at": "2026-01-01T10:00:00", "sum": "12,5"}))); ["/day", "/at", "/sum"].into_iter().filter(|p| r.notes.iter().any(|n| n.at == *p)).collect::<Vec<_>>().join(", ") }, "");
    t.row(21, "`+03:00` and 12345678901234567.89", "ok", of::<Times>(json!({"at": "2026-01-01T10:00:00+03:00", "sum": "12345678901234567.89"})), "");
    t.row(22, "formats time, uuid, int64, url, email, duration", "ok; /big, /id, /mail, /time, /url, /wait", format!("{}; {}", of::<Formats>(json!({"time": "23:59", "id": "123e4567-e89b-12d3-a456-426614174000", "big": "9007199254740993", "url": "https://x/y", "mail": "a@b.co", "wait": "PT5M"})), of::<Formats>(json!({"time": "25:00", "id": "123", "big": "9.5", "url": "x y", "mail": "a@", "wait": "5m"})).replace(" format", "")), "");
    t.row(23, "a limit on each entry", "/scores/1 range", of::<Scores>(json!({"scores": [3, 12]})), "");
    t.row(24, "max_bytes", "ok; /key max_bytes", format!("{}; {}", of::<Bytes>(json!({"key": "abcd"})), of::<Bytes>(json!({"key": "ééé"}))), "");
    t.row(25, "a file by link", "ok", of::<Doc>(json!({"file": "https://example.com/two.pdf"})), "");
    t.row(26, "a file inside the document", "ok", of::<Doc>(json!({"file": {"$type": "file", "name": "a.txt", "data": "aGk="}})), "");
    t.row(27, "a select with own values beside the options", "ok", "cannot be said", "I: options come from a source, which never refuses a stored value; a fixed list with own values beside it has no word");
    t.row(28, "null in a list of open values", "Ok(Open { list: [Null, Number(1)] })", got::<Open>(json!({"list": [null, 1]})), "");
    t.row(29, "`\"\"` for a required text", "/name required", of::<Texts>(json!({"name": ""})), "");
    t.row(30, "`\"\"` for a required secret", "/key required", of::<Keys>(json!({"key": ""})), "");
    t.row(31, "an absent list", "/rows required", of::<Rows>(json!({})), "D: no rows is an answer; who needs one writes `items = 1..`");
    t.row(32, "a required JSON field holds null", "/any required", of::<Json1>(json!({"any": null})), "D: null is a JSON value; absent is refused");
    t.row(33, "a value that does not apply has the wrong kind", "/address type_mismatch", { let r = check::<Row>(Draft::new(json!({"by": "chat", "address": 5}))); format!("{}, aside {:?}", said(&r), r.aside) }, "D: it goes aside with a report, whatever its kind; the code never sees it");
    t.row(34, "5.0 is 5; 1e30 and u64::MAX are refused", "ok; refused; refused", [json!(5.0), json!(1e30), json!(u64::MAX)].map(|n| if of::<Small>(json!({"n": n})) == "ok" { "ok" } else { "refused" }).join("; "), "");
    t.row(35, "an old name is read", "Ok(Old { title: \"a\" })", got::<Old>(json!({"titel": "a"})), "");
    t.row(36, "old and new name together", "Ok(Old { title: \"new\" })", got::<Old>(json!({"titel": "old", "title": "new"})), "D: two answers to one question are an error, not a choice of ours");
    t.row(37, "emit_as: another key on the way out", "another key", "cannot be said", "I: an output has the keys of its type; no word renames on the way out only");
    t.row(38, "a ban on expressions covers what is below", "/options/name takes_no_expression", with::<Shut>(json!({"options": {"name": null}}), "/options/name"), "");
    t.row(39, "the ban lets data of another node through", "ok", said(&check::<Shut>(Draft::new(json!({"options": {"name": null}})).reference("/options/name", "n1", "text"))), "");
    t.row(40, "must be an expression", "refused", "cannot be said", "I: no word");
    t.row(41, "all mistakes at once while one value waits", "/count range, /title wrong_kind", with::<Three>(json!({"title": 5, "count": 12, "urgent": null}), "/urgent"), "");
    t.row(42, "transformers (trim, lowercase, replace)", "changed", "cannot be said", "I: the check never changes a value; the code trims");
    t.row(43, "secrets, unknown keys and arms that are gone are withheld", "nothing", { let r = check::<Conn>(Draft::new(json!({"host": "h", "tokn": "s3cret", "login": {"mode": "basic", "value": {"user": "u", "password": "s3cret", "token": "s3cret"}}}))); if format!("{:?} {:?}", r.draft, r.notes).contains("s3cret") { "shown" } else { "nothing" } }, "");
    t.row(44, "an object where a text belongs is withheld", "nothing", { let r = check::<Conn>(Draft::new(json!({"host": {"token": "s3cret"}, "login": {"mode": "token", "value": {"token": "t"}}}))); if format!("{:?} {:?}", r.draft, r.notes).contains("s3cret") { "shown" } else { "nothing" } }, "");
    t.row(45, "text that looks like a template stays data", "Ok(Json1 { any: Array [String(\"{{ x }}\"), Object {\"$expr\": String(\"y\")}] })", got::<Json1>(json!({"any": ["{{ x }}", {"$expr": "y"}]})), "");
    t.row(46, "any JSON and a scalar as root", "Ok(Array [Null]); Ok(5)", format!("{}; {}", got::<Value>(json!([null])), got::<u32>(json!(5))), "");
    t.row(47, "() as input", "Ok(()); Ok(())", format!("{}; {}", got::<()>(json!({})), got::<()>(Value::Null)), "");
    t.row(48, "external tagging", "Ok(Text { text: \"a\" })", got::<Outer>(json!({"text": {"text": "a"}})), "");
    let count = |m: char| t.0.iter().filter(|r| r.4 == m).count();
    println!("q2: 48 rows: S {} D {} W {} I {}", count('S'), count('D'), count('W'), count('I'));
    assert_eq!(t.0.len(), 48); assert_eq!((count('S'), count('D'), count('W'), count('I')), (39, 4, 0, 5));
}
#[test]
fn q2_the_hostile_documents() {
    let all: Value = serde_json::from_str(include_str!("hostile.json")).unwrap();
    let form = Ref::Own(Arc::new(form::parse(&all["form"], &Known::default()).unwrap()));
    let codes = |r: &Report<()>| -> Value { r.notes.iter().filter(|n| n.error).map(|n| json!(format!("{} {}", n.at, n.code))).collect() };
    let (mut right, mut refused, mut unread) = (0, 0, 0);
    for d in all["docs"].as_array().unwrap() {
        let name = &d["name"];
        let Ok(sources) = serde_json::from_value::<Vec<form::Source>>(d["sources"].clone()) else { assert!(d["check"].is_null(), "{name}"); unread += 1; println!("  not read   {name}"); continue };
        let r = check_shape(form.clone(), Draft { sources, ..Draft::new(d["data"].clone()) });
        assert!(!format!("{:?} {:?}", r.draft, r.notes).contains("SEC-"), "{name} shows a secret");
        assert_eq!(codes(&r), d["check"], "{name}");
        let results: BTreeMap<String, Value> = serde_json::from_value(d["results"].clone()).unwrap();
        let end = match r.valid { None => { println!("  refused    {name}"); refused += 1; continue } Some(v) if results.is_empty() => { right += 1; println!("  right      {name}"); let _: &Node = v.node(); continue } Some(v) => v.fill(&results) };
        assert_eq!(codes(&end), d["run"], "{name}");
        if end.valid.is_some() { right += 1; println!("  right      {name}") } else { refused += 1; println!("  refused at the run {name}") }
    }
    println!("q2: {} hostile documents: {refused} refused at their address, {unread} refused by the reader, {right} right, 0 panics, 0 secrets shown", refused + unread + right);
}
