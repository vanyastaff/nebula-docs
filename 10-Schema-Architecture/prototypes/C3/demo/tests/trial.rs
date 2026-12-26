use demo::*;
use nebula_form::serde_json::{Value, json};
use nebula_form::*;
use std::collections::BTreeMap;
use std::time::Duration;

fn doc(data: Value, sources: Value) -> Tree {
    Tree::read(data, nebula_form::serde_json::from_value(sources).unwrap()).unwrap()
}
fn run<T: Rooted>(t: Tree) -> Result<Valid, Refused> {
    check(&T::edition().form, &kinds(), t)
}
fn code<T: Rooted>(data: Value) -> T {
    run::<T>(data.into())
        .map_err(|r| r.lines())
        .unwrap()
        .ready()
        .unwrap()
        .take()
        .unwrap()
}
fn wrong<T: Rooted>(data: Value) -> Vec<String> {
    run::<T>(data.into()).map(|_| ()).unwrap_err().lines()
}
const DE: &str = "DE89370400440532013000";

#[test]
fn every_form_is_admitted() {
    let k = kinds();
    let all = [
        t1::RequestInput::edition(),
        t3::AuthInput::edition(),
        t4::Chat::edition(),
        t7::Query::edition(),
        t7::Page::edition(),
        t8::Jobs::edition(),
        t8::IssueUpdate::edition(),
        t10::Pool::edition(),
        s17::Order::edition(),
        payout::Payout::edition(),
        v1::Payout::edition(),
    ];
    for e in all {
        assert_eq!(e.admit(&k), []);
        // The document says everything: written, read, and the same name.
        assert_eq!(
            Form::from_json(&e.form.to_json()).unwrap().id(),
            e.form.id()
        );
    }
}
#[test]
fn t1_defaults_reach_the_code() {
    let r: t1::RequestInput =
        code(json!({"path": "/orders/42", "body": {"mode": "text", "value": {"text": "hi"}}}));
    assert_eq!(
        (r.method, r.max_attempts, r.accept_rejections),
        (t1::Method::Get, 3, false)
    );
    assert_eq!(
        r.body,
        t1::Body::Text {
            text: "hi".into(),
            content_type: "text/plain; charset=utf-8".into()
        }
    );
    let five = json!({"pth": "/x", "method": "get", "max_attempts": 11, "headers": [{"name": "a", "value": "1"}, {"name": "a", "value": 2}]});
    assert_eq!(
        wrong::<t1::RequestInput>(five),
        [
            "/headers/1/value wrong_kind",
            "/headers unique",
            "/max_attempts range",
            "/method not_an_option",
            "/path required",
            "/pth unknown_field"
        ]
    );
}
#[test]
fn t3_a_stale_secret_is_sealed_and_never_reaches_the_code() {
    // The person filled in `basic`, then chose `bearer` by an expression, then `none`.
    let stale = json!({"user": "ann", "password": "hunter2"});
    let one = |mode: Value| json!({"auth": {"mode": mode, "value": stale}});
    let v = run::<t3::AuthInput>(one(json!("none")).into()).unwrap();
    assert_eq!(v.report.aside, ["/auth/value"]);
    assert!(!format!("{v:?}").contains("hunter2"));
    let mut vault = Vault::new();
    let s = v.draft().clone().stow(vec![], &mut vault).unwrap();
    assert!(!s.to_json().to_string().contains("hunter2") && vault.len() == 1);
    assert!(matches!(
        v.ready().unwrap().take::<t3::AuthInput>().unwrap().auth,
        t3::Auth::None
    ));
    // `bearer`: the password is aside, the token is missing. Both at once.
    let r = run::<t3::AuthInput>(one(json!("bearer")).into()).unwrap_err();
    assert_eq!(
        (r.lines(), r.aside.clone()),
        (
            vec!["/auth/value/token required".into()],
            vec!["/auth/value/password".into(), "/auth/value/user".into()]
        )
    );
    assert!(!format!("{r:?}").contains("hunter2"));
    // The deciding value is an expression: every alternative is looked at, nothing is in clear.
    let src = json!([{"kind": "expression", "path": "/auth/mode", "text": "$input.auth"}]);
    let v = run::<t3::AuthInput>(doc(one(Value::Null), src)).unwrap();
    println!("before the run: {:#?}", v.report.lines());
    assert!(!format!("{v:?}").contains("hunter2"));
    assert_eq!(v.report.lines().len(), 8);
    let late = |_: &Speaks, v: Value| Ok(v.into());
    let go = |mode: &str| {
        settle(
            &t3::AuthInput::edition().form,
            &kinds(),
            &v,
            &BTreeMap::from([("/auth/mode".to_owned(), json!(mode))]),
            &late,
        )
    };
    match go("digest").unwrap().take::<t3::AuthInput>().unwrap().auth {
        t3::Auth::Digest { password, .. } => assert_eq!(password.reveal(), "hunter2"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        go("bearer").unwrap_err().lines(),
        ["/auth/value/token required"]
    );
    // Wrong in every way is wrong now, before any result is there.
    let src = json!([{"kind": "expression", "path": "/filter/mode", "text": "$input.op"}]);
    let r = run::<t7::Query>(doc(
        json!({"filter": {"mode": null, "value": {"colum": 1}}}),
        src,
    ))
    .unwrap_err();
    assert_eq!(r.lines()[0], "/filter wrong_in_every_alternative");
}
#[test]
fn t4_a_condition_on_a_field_of_a_nested_struct() {
    let chat =
        |model: &str, options: Value| json!({"model": model, "messages": [], "options": options});
    let c: t4::Chat = code(chat("o3", json!({"effort": "high", "temperature": 9})));
    assert_eq!(
        (c.options.effort, c.options.temperature),
        (Some(t4::Effort::High), None)
    );
    assert_eq!(
        wrong::<t4::Chat>(chat("o3", json!({"temperature": 0.5}))),
        ["/options/effort required"]
    );
    assert_eq!(
        wrong::<t4::Chat>(chat("gpt", json!({"temperature": 9}))),
        ["/options/temperature range"]
    );
    let c: t4::Chat = code(json!({"model": "gpt", "options": {"effort": "low"}}));
    assert_eq!(c.options.effort, None);
    // S5: the model is an expression. Before: a warning. After: a verdict.
    let src = json!([{"kind": "expression", "path": "/model", "text": "$input.model"}]);
    let v = run::<t4::Chat>(doc(
        json!({"model": null, "options": {"temperature": 9}}),
        src,
    ))
    .unwrap();
    assert_eq!(
        v.report.lines(),
        ["/options/temperature range if its condition holds"]
    );
    assert_eq!(
        v.report.waiting.keys().collect::<Vec<_>>(),
        ["/model", "/options/effort", "/options/temperature"]
    );
    let go = |m: &str| {
        settle(
            &t4::Chat::edition().form,
            &kinds(),
            &v,
            &BTreeMap::from([("/model".to_owned(), json!(m))]),
            &|_, v| Ok(v.into()),
        )
    };
    assert_eq!(
        go("gpt").unwrap_err().lines(),
        ["/options/temperature range"]
    );
    assert_eq!(go("o1").unwrap_err().lines(), ["/options/effort required"]);
}
#[test]
fn t7_t8_t10() {
    let test = json!({"mode": "test", "value": {"column": "a", "op": "eq", "value": {"mode": "x", "$expr": 1}}});
    let q: t7::Query = code(
        json!({"filter": {"mode": "all", "value": {"of": [test, {"mode": "not", "value": {"of": test}}]}}}),
    );
    let t7::Filter::All { of } = &q.filter else {
        panic!()
    };
    assert_eq!(of.len(), 2);
    let bad = json!({"filter": {"mode": "not", "value": {"of": {"mode": "any", "value": {"of": [{"mode": "test", "value": {"column": 1, "op": "eq"}}]}}}}});
    assert_eq!(
        wrong::<t7::Query>(bad),
        [
            "/filter/value/of/value/of/0/value/column wrong_kind",
            "/filter/value/of/value/of/0/value/value required"
        ]
    );
    let p: t7::Page = code(
        json!({"top": {"title": "a", "links": [{"url": "u", "block": {"title": "b", "links": [{"url": "v"}]}}]}}),
    );
    assert_eq!(p.top.links[0].block.as_ref().unwrap().links[0].url, "v");

    let jobs: t8::Jobs = code(json!([{"image": "a", "env": {"A/B": "1"}, "ports": [80]}]));
    assert_eq!(jobs.0[0].env["A/B"], "1");
    assert_eq!(
        wrong::<t8::Jobs>(json!([{"image": "a", "env": {"A/B": 1}, "ports": []}])),
        ["/0/env/A~1B wrong_kind", "/0/ports length"]
    );
    let u: t8::IssueUpdate = code(
        json!({"number": 1, "title": {"mode": "set", "value": "x"}, "assignee": {"mode": "clear"}}),
    );
    assert_eq!(
        (u.title, u.assignee),
        (Patch::Set("x".into()), Patch::Clear)
    );

    let p: t10::Pool = code(json!({"min": 2}));
    assert_eq!(
        p,
        t10::Pool {
            min: 2,
            max: 10,
            acquire: Duration::from_secs(30)
        }
    );
    assert_eq!(
        wrong::<t10::Pool>(json!({"min": 11, "acquire": "soon"})),
        ["/acquire duration", " ordered"]
    );
    assert_eq!(fresh(t10::Pool::edition()).data, json!({"max": 20}));
}
/// Made by a person at run time, stored, answered after three weeks and a deploy.
#[test]
fn t13_a_form_without_a_type() {
    let k = kinds();
    let when = Cond::Is(
        Read {
            up: 0,
            path: "/decision".into(),
        },
        vec![json!("refuse")],
    );
    let make = |options: &[&str]| {
        Draft::new()
            .ask(
                "decision",
                Shape::Choice(options.iter().map(|s| (*s).to_owned()).collect()),
                Absent::Must,
            )
            .ask_if(
                "reason",
                Shape::Text,
                Absent::Must,
                Some(when.clone()),
                vec![],
            )
            .freeze(&k)
    };
    let form = make(&["approve", "refuse"]).unwrap();
    let row = json!({"form": form.id(), "document": form.to_json()}).to_string();
    let edited = make(&["approve", "refuse", "ask again"]).unwrap();
    // three weeks later
    let row: Value = nebula_form::serde_json::from_str(&row).unwrap();
    let form = Form::from_json(&row["document"]).unwrap();
    assert!(row["form"] == *form.id() && form.id() != edited.id());
    assert_eq!(
        check(&form, &k, json!({"decision": "refuse"}).into())
            .unwrap_err()
            .lines(),
        ["/reason required"]
    );
    check(&form, &k, json!({"decision": "approve"}).into())
        .unwrap()
        .ready()
        .unwrap();
    assert!(plan(&k, &form, &edited, &Moves::default(), Goal::Upgrade).is_clean());
    // Mistakes of the person who makes the form, all at once, before it is stored.
    let bad = Draft::new()
        .ask_if(
            "a",
            Shape::Text,
            Absent::Means(json!(3)),
            Some(Cond::Given(Read {
                up: 0,
                path: "/b".into(),
            })),
            vec![],
        )
        .ask("a", Shape::Secret, Absent::Must)
        .freeze(&k)
        .unwrap_err();
    assert_eq!(
        bad.iter().map(|f| f.code.as_str()).collect::<Vec<_>>(),
        ["reads_nothing", "bad_or_same_key"]
    );
}

fn payout_doc() -> (Value, Value) {
    (
        json!({"db": null, "message": {"title": null}, "format": {"mode": "template", "value": {"name": "oct"}},
        "lines": [{"account": DE, "amount": 10.5}, {"account": null, "amount": 3.0, "speed": "instant", "reason": "late"}],
        "auth": {"mode": "basic", "value": {"user": "ann", "password": "hunter2"}}, "schedule": "0 6 1 * *"}),
        json!([{"kind": "use", "path": "/db", "id": "main", "of": "postgres.database"},
        {"kind": "template", "path": "/message/title", "text": "Payout {{ $input.month }}"},
        {"kind": "expression", "path": "/lines/1/account", "text": "$input.iban"}]),
    )
}
#[test]
fn the_mixed_form_from_the_editor_to_the_code() {
    let k = kinds();
    let e = payout::Payout::edition();
    let (data, sources) = payout_doc();
    let v = run::<payout::Payout>(doc(data, sources)).unwrap();
    assert_eq!(
        v.report.waiting.keys().collect::<Vec<_>>(),
        ["/lines", "/lines/1/account", "/message/title"]
    );
    let mut vault = Vault::new();
    let stored = v.draft().clone().stow(vec![], &mut vault).unwrap();
    println!("STORED {}", stored.to_json());
    println!(
        "EDITOR {}",
        editor(&e.form, &e.look, Some(&stored), Some(&v.report))
    );
    assert!(!stored.to_json().to_string().contains("hunter2"));

    // Disclosure: the edit form has the place of the secret and not the secret.
    let (form, held) = disclose(&stored);
    assert_eq!(held, ["/auth/value/password"]);
    assert!(!form.to_string().contains("hunter2"));
    // The person changes the title and keeps the secret; then somebody asks for a stranger's one.
    let mut edit = stored.clone();
    edit.sources.retain(|s| s.path != "/message/title");
    edit.data["message"]["title"] = json!("Payout");
    let edit = check(&e.form, &k, edit.tree().unwrap()).unwrap();
    let again = submit(&stored, edit.draft(), &mut vault).unwrap();
    assert_eq!(
        (again.data["message"]["title"].clone(), vault.len()),
        (json!("Payout"), 1)
    );
    let mut thief = again.clone();
    let Some(p) = thief
        .sources
        .iter_mut()
        .find(|p| p.path == "/auth/value/password")
    else {
        panic!()
    };
    p.source.from = From::Held { id: "s9".into() };
    let thief = check(&e.form, &k, thief.tree().unwrap()).unwrap();
    assert_eq!(
        submit(&again, thief.draft(), &mut vault).unwrap_err(),
        ["/auth/value/password"]
    );

    // The run.
    let v = check(&e.form, &k, open(&again, &e.form, &k, &vault).unwrap()).unwrap();
    let result = |iban: &str| {
        settle(
            &e.form,
            &k,
            &v,
            &BTreeMap::from([("/lines/1/account".to_owned(), json!(iban))]),
            &|_, v| Ok(v.into()),
        )
    };
    assert_eq!(result(DE).unwrap_err().lines(), ["/lines unique"]);
    assert_eq!(
        result("nonsense").unwrap_err().lines(),
        ["/lines/1/account acme.iban"]
    );
    let p: payout::Payout = result("DE02120300000000202051").unwrap().take().unwrap();
    assert_eq!(
        (p.db.id.as_str(), p.attempts, p.lines[1].speed.clone()),
        ("main", 5, payout::Speed::Instant)
    );
    assert!(matches!(p.auth, t3::Auth::Basic { password, .. } if password.reveal() == "hunter2"));
}
#[test]
fn three_wrong_rows_and_a_secret() {
    let (mut data, sources) = payout_doc();
    data["lines"] = json!([{"account": "x", "amount": 1.0}, {"account": null, "amount": 0.0}, {"account": DE, "amount": 1.0, "speed": "instant"}]);
    data["auth"]["value"] = json!({"user": 7, "password": "hunter2", "pasword": "hunter3"});
    let r = run::<payout::Payout>(doc(data, sources)).unwrap_err();
    assert_eq!(
        r.lines(),
        [
            "/auth/value/user wrong_kind",
            "/auth/value/pasword unknown_field",
            "/lines/0/account acme.iban",
            "/lines/1/amount range",
            "/lines/2/reason required"
        ]
    );
    let all = format!("{r:?}");
    assert!(!all.contains("hunter2") && !all.contains("hunter3") && all.contains("near"));
}
/// S6: whatever a webhook body looks like, it is data.
#[test]
fn data_never_becomes_code() {
    let evil = json!({"a": "{{ secrets.token }}", "$expr": "1", "mode": "json", "kind": "use", "sources": [{"kind": "use", "path": "/db", "id": "x", "of": "postgres.database"}]});
    let r: t1::RequestInput = code(
        json!({"path": "{{ secrets.token }}", "body": {"mode": "json", "value": {"json": evil}}}),
    );
    assert_eq!(
        (r.path.as_str(), r.body),
        ("{{ secrets.token }}", t1::Body::Json { json: evil.clone() })
    );
    // The same thing in the place of a component is a wrong value, not a component.
    let (mut data, mut src) = payout_doc();
    data["db"] = evil["sources"][0].clone();
    src.as_array_mut().unwrap().remove(0);
    assert_eq!(
        run::<payout::Payout>(doc(data, src.clone()))
            .unwrap_err()
            .lines(),
        ["/db wrong_kind"]
    );
    // A source must point at an empty place, and a component at a place for one.
    let on = json!([{"kind": "use", "path": "/path", "id": "main", "of": "postgres.database"}]);
    assert!(
        Tree::read(
            json!({"path": "/x"}),
            nebula_form::serde_json::from_value(on.clone()).unwrap()
        )
        .is_err()
    );
    assert_eq!(
        run::<t1::RequestInput>(doc(json!({"path": null}), on))
            .unwrap_err()
            .lines(),
        ["/path wrong_kind"]
    );
}
/// S7: an old reader meets something new.
#[test]
fn an_old_reader() {
    let mut newer = payout::Payout::edition().form.to_json();
    let old = Kinds::core();
    // A check by name that this build does not have: the form is readable, a run is not possible.
    let f = Form::from_json(&newer).unwrap();
    assert!(f.needs().contains("acme.iban") && f.freeze(&old).is_err());
    let f = Form::from_json(&newer).unwrap();
    let (data, sources) = payout_doc();
    let r = check(&f, &old, doc(data, sources)).unwrap_err();
    assert_eq!(
        r.lines(),
        ["/lines/0/account cannot_check", "/schedule cannot_check"]
    );
    // A new base shape: refused as a whole.
    newer["record"][0]["shape"] = json!({"is": "matrix"});
    assert_eq!(
        Form::from_json(&newer).unwrap_err(),
        "not a form: unknown shape Some(\"matrix\")"
    );
}
#[test]
fn t15_what_json_schema_does_not_say() {
    let e = payout::Payout::edition();
    let x = json_schema(&e.form, &e.look, &kinds(), &["/attempts"]);
    x.lost.iter().for_each(|(at, why)| println!("{at}: {why}"));
    let text = x.schema.to_string();
    assert!(!text.contains("password") && !text.contains("attempts"));
    assert_eq!(x.lost.len(), 13);
    let x = json_schema(
        &t7::Query::edition().form,
        &t7::Query::edition().look,
        &kinds(),
        &[],
    );
    println!("{}", x.schema);
    assert!(
        x.schema
            .to_string()
            .contains("\"$ref\":\"#/properties/filter\"")
    );
}
#[test]
fn the_laws_of_the_kinds() {
    let k = kinds();
    let r = |a: i64, b: i64| json!({"min": a, "max": b});
    let ranges = [r(1, 10), r(1, 5), r(0, 11), json!({"min": 3}), json!({})];
    for id in ["range", "length"] {
        Kinds::law(k.get(id).unwrap(), &ranges).unwrap();
    }
    for id in ["acme.iban", "acme.cron", "duration"] {
        Kinds::law(k.get(id).unwrap(), &[json!({})]).unwrap();
    }
}
/// The label, the help and the order are not in the name.
#[test]
fn a_label_is_not_the_form() {
    let e = t10::Pool::edition();
    let mut look = e.look.clone();
    look.get_mut("/max").unwrap().label = "Наибольшее число".into();
    let doc = editor(&e.form, &look, None, None);
    assert_eq!(doc["form"]["id"], e.form.id());
}
/// S17: a row reads itself, the outer record and the alternative that was chosen there.
#[test]
fn s17_a_condition_in_a_row() {
    let order = |company: bool, target: Value, item: Value| json!({"company": company, "target": target, "items": [item]});
    let mail = || json!({"mode": "mail", "value": {"to": "a"}});
    let sms = || json!({"mode": "sms", "value": {"phone": "1"}});
    let item = |sku: &str| json!({"sku": sku, "net": 1.5});
    assert_eq!(
        wrong::<s17::Order>(order(true, mail(), item("a"))),
        [
            "/items/0/subject required",
            "/items/0/tax required",
            "/items/0/vat_id required"
        ]
    );
    assert_eq!(
        wrong::<s17::Order>(order(false, mail(), item("free"))),
        ["/items/0/subject required"]
    );
    let o: s17::Order = code(order(false, sms(), item("free")));
    assert_eq!((o.items[0].net, o.items[0].tax), (Some(1.5), None));
    let both = json!({"sku": "free", "net": 1.5, "gross": 2.0});
    assert_eq!(
        wrong::<s17::Order>(order(false, sms(), both)),
        ["/items/0 exactly_one"]
    );
}
/// Expressions inside open data, a pattern, and faults of `freeze`.
#[test]
fn small_things() {
    let k = kinds();
    let src = json!([{"kind": "expression", "path": "/body/value/json/a/1", "text": "$input.x"}]);
    let data =
        json!({"path": "/p", "body": {"mode": "json", "value": {"json": {"a": [1, null, 3]}}}});
    let v = run::<t1::RequestInput>(doc(data, src)).unwrap();
    assert_eq!(
        v.report.waiting.keys().collect::<Vec<_>>(),
        ["/body/value/json/a/1"]
    );
    let get = |v: Value| Form::from_json(&v).unwrap().freeze(&k);
    let f = get(json!({"record": [{"key": "a", "shape": {"is": "text",
        "checks": [{"id": "pattern", "args": {"re": "^o"}}]}}]}))
    .unwrap();
    assert!(check(&f, &k, json!({"a": "o1"}).into()).is_ok());
    assert_eq!(
        check(&f, &k, json!({"a": "x"}).into()).unwrap_err().lines(),
        ["/a pattern"]
    );
    let is = |p: &str| json!({"is": [{"path": p}, ["x"]]});
    let faults = get(json!({"record": [
        {"key": "s", "shape": {"is": "secret"}},
        {"key": "a", "shape": {"is": "text"}, "when": is("/s")},
        {"key": "b", "shape": {"is": "text"}, "when": is("/c")},
        {"key": "c", "shape": {"is": "text"}, "when": is("/b")}]}))
    .unwrap_err();
    let codes = |f: &[Fault]| -> Vec<String> {
        let all: std::collections::BTreeSet<_> = f.iter().map(|f| f.code.clone()).collect();
        all.into_iter().collect()
    };
    assert_eq!(codes(&faults), ["decides_about_itself", "secret_decides"]);
    // Defaults are judged in a second round, when the structure is right.
    let faults = get(json!({"record": [
        {"key": "d", "absent": {"means": "x"}, "shape": {"is": "int"}}]}))
    .unwrap_err();
    assert_eq!(codes(&faults), ["default_does_not_fit"]);
}
