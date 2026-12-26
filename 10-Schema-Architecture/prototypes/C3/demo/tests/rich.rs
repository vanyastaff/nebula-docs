//! The rich end: one form and one or two tests each.
use demo::rich::*;
use demo::*;
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;
use std::collections::BTreeMap;

fn doc(data: Value, sources: Value) -> Tree {
    Tree::read(data, from_value(sources).unwrap()).unwrap()
}
fn run<T: Rooted>(t: impl Into<Tree>) -> Result<Valid, Refused> {
    check(&T::edition().form, &kinds(), t.into())
}
fn code<T: Rooted>(t: impl Into<Tree>) -> T {
    run::<T>(t)
        .map_err(|r| r.lines())
        .unwrap()
        .ready()
        .unwrap()
        .take()
        .unwrap()
}
fn wrong<T: Rooted>(t: impl Into<Tree>) -> Vec<String> {
    run::<T>(t).map(drop).unwrap_err().lines()
}
#[test]
fn every_rich_form_is_admitted() {
    for e in [
        t6::Append::edition(),
        t12::Invoice::edition(),
        flat::List::edition(),
        tune::Chat::edition(),
        contact::Contact::edition(),
        contact::Update::edition(),
        t14::Response::edition(),
    ] {
        assert_eq!(e.admit(&kinds()), []);
        assert_eq!(
            Form::from_json(&e.form.to_json()).unwrap().id(),
            e.form.id()
        );
    }
}

// ---------- T6, S9
type Columns = Vec<(String, &'static str)>;
fn base(columns: Columns) -> Live {
    let names = ["bills", "carts", "orders", "parts", "users"];
    let tables = names
        .iter()
        .map(|n| (n.to_string(), columns.clone()))
        .collect();
    Live::default().with::<Postgres>("db1", Database(BTreeMap::from([("public".into(), tables)])))
}
fn columns() -> Columns {
    vec![
        ("id".into(), "int"),
        ("email".into(), "text"),
        ("note".into(), "text?"),
    ]
}
fn loaders() -> Loaders {
    Loaders::default()
        .with(t6::Schemas)
        .with(t6::Tables)
        .with(t6::Columns)
}
fn ask(d: &Tree, at: &str, q: Query, live: &Live) -> Answer {
    let e = t6::Append::edition();
    loaders().ask(&e.form, &e.look, &kinds(), d, at, &q, live)
}
fn db(data: Value) -> Tree {
    doc(
        with(data, json!({"db": null})),
        json!([{"path": "/db", "kind": "use", "id": "db1", "of": "postgres.database"}]),
    )
}
fn names(a: Answer) -> (Vec<String>, Option<String>) {
    let Answer::Loaded(Loaded::Page { offers, next }) = a else {
        panic!("{a:?}")
    };
    (offers.iter().map(|o| o.label.clone()).collect(), next)
}
#[test]
fn t6_a_loader_works_through_the_connection_chosen_in_the_same_form() {
    let live = base(columns());
    let d = db(json!({"schema": "public"}));
    let (one, next) = names(ask(&d, "/table", Query::default(), &live));
    assert_eq!(
        (one, next.as_deref()),
        (
            vec![
                "Table bills".to_string(),
                "Table carts".into(),
                "Table orders".into()
            ],
            Some("orders")
        )
    );
    assert_eq!(
        names(ask(
            &d,
            "/table",
            Query {
                page: next,
                ..Query::default()
            },
            &live
        ))
        .0,
        ["Table parts", "Table users"]
    );
    assert_eq!(
        names(ask(
            &d,
            "/table",
            Query {
                search: "ar".into(),
                ..Query::default()
            },
            &live
        ))
        .0,
        ["Table carts", "Table parts"]
    );
    // The label of a value that is already stored, without a list.
    let of = Query {
        label_of: Some(json!("users")),
        ..Query::default()
    };
    assert_eq!(names(ask(&d, "/table", of, &live)).0, ["Table users"]);
    // In a row, with needs outside of it.
    let d = db(json!({"schema": "public", "sort": [{"column": "x"}, {"column": ""}]}));
    assert_eq!(
        names(ask(&d, "/sort/1/column", Query::default(), &live))
            .0
            .len(),
        3
    );
}
#[test]
fn t6_what_waits_what_fails_what_lies() {
    let live = base(columns());
    let waits = |d: &Tree, at: &str| match ask(d, at, Query::default(), &live) {
        Answer::Waits(w) => w,
        a => panic!("{a:?}"),
    };
    assert_eq!(waits(&json!({}).into(), "/table"), ["/db", "/schema"]);
    // An expression has no answer before the run, and a wrong answer is none.
    let e = doc(
        json!({"schema": null, "db": null}),
        json!([{"path": "/db", "kind": "use", "id": "db1", "of": "postgres.database"}, {"path": "/schema", "kind": "expression", "text": "$in.s"}]),
    );
    assert_eq!(waits(&e, "/table"), ["/schema"]);
    assert_eq!(waits(&db(json!({"schema": 5})), "/table"), ["/schema"]);
    // Somebody else's connection.
    let d = doc(
        json!({"schema": "public", "db": null}),
        json!([{"path": "/db", "kind": "use", "id": "db9", "of": "postgres.database"}]),
    );
    assert!(matches!(
        ask(&d, "/table", Query::default(), &live),
        Answer::Failed(LoadFail::NotAllowed)
    ));
    assert!(matches!(
        ask(
            &db(json!({"schema": "x"})),
            "/table",
            Query::default(),
            &live
        ),
        Answer::Failed(LoadFail::Down(_))
    ));
    // An offer that would be no answer here does not reach the person.
    struct Bad;
    impl Load for Bad {
        const ID: &'static str = "postgres.tables";
        type Needs = ();
        fn load(&self, _: (), _: &Query, _: &Live) -> Result<Loaded, LoadFail> {
            Ok(Loaded::Page {
                offers: vec![
                    Offer {
                        value: json!(5),
                        label: "five".into(),
                    },
                    Offer {
                        value: json!("t"),
                        label: "t".into(),
                    },
                ],
                next: None,
            })
        }
    }
    let ed = t6::Append::edition();
    let a = Loaders::default().with(Bad).ask(
        &ed.form,
        &ed.look,
        &kinds(),
        &db(json!({"schema": "public"})),
        "/table",
        &Query::default(),
        &live,
    );
    assert!(matches!(a, Answer::Lied { dropped: 1, .. }), "{a:?}");
    // Another connection: everything below has to be asked again.
    let all = hang_on(&ed.look, "/db");
    assert_eq!(
        all.iter().map(String::as_str).collect::<Vec<_>>(),
        ["/row", "/schema", "/sort/*/column", "/table"]
    );
}
#[test]
fn s9_columns_of_a_table_with_the_trace_of_the_shape_that_was_seen() {
    let d = db(json!({"schema": "public", "table": "users"}));
    let Answer::Loaded(Loaded::Shape(seen)) = ask(&d, "/row", Query::default(), &base(columns()))
    else {
        panic!()
    };
    let mut k = kinds();
    k.see(seen.clone()).unwrap();
    let form = &t6::Append::edition().form;
    let filled =
        |row: Value| db(json!({"schema": "public", "table": "users", "row": row, "sort": []}));
    let d = filled(json!({"form": seen.id(), "value": {"id": 7, "email": "a@b"}}));
    let a: t6::Append = check(form, &k, d.clone())
        .unwrap()
        .ready()
        .unwrap()
        .take()
        .unwrap();
    assert_eq!(
        (a.row.values.get("id"), a.row.values.get("note")),
        (Some(&json!(7)), None)
    );
    // Checked like any other answer, and an expression in a cell waits.
    let r = check(
        form,
        &k,
        filled(json!({"form": seen.id(), "value": {"id": "x", "emial": "a"}})),
    )
    .unwrap_err();
    assert_eq!(
        r.lines(),
        [
            "/row/value/email required",
            "/row/value/id wrong_kind",
            "/row/value/emial unknown_field"
        ]
    );
    let mut late = d.clone();
    assert!(late.put(
        "/row/value/id",
        Tree::From(from_value(json!({"kind": "expression", "text": "$in.id"})).unwrap())
    ));
    let v = check(form, &k, late).unwrap();
    assert!(
        v.report.waiting.contains_key("/row/value/id"),
        "{:?}",
        v.report
    );
    assert_eq!(
        settle(
            form,
            &k,
            &v,
            &BTreeMap::from([("/row/value/id".into(), json!("no"))]),
            &|_, v| Ok(v.into())
        )
        .unwrap_err()
        .lines(),
        ["/row/value/id wrong_kind"]
    );
    // The shape is not known here: never "fine".
    assert_eq!(
        check(form, &kinds(), d.clone()).unwrap_err().lines(),
        ["/row/form shape_not_known"]
    );
    // The table has changed since. The trace says what that means for the stored row.
    let mut now = columns();
    now[0].1 = "text";
    now.push(("tenant".into(), "text"));
    let now = t6::columns_form(&now).unwrap();
    let gaps = drift(&k, &seen.id(), &now).unwrap();
    assert_eq!(
        gaps.iter()
            .map(|g| format!("{} {}", g.at, g.code))
            .collect::<Vec<_>>(),
        ["/id other_kind", "/tenant no_answer"]
    );
}

// ---------- T12
fn bill() -> Value {
    json!({"issued": "2026-02-28", "due": "2026-03-01", "total": "10.00"})
}
fn with(mut base: Value, more: Value) -> Value {
    base.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    base
}
#[test]
fn t12_days_instants_and_amounts_have_a_real_order() {
    let i: t12::Invoice = code(bill());
    assert!(i.issued < i.due && i.paid.text() == "0");
    let w = |more: Value| wrong::<t12::Invoice>(with(bill(), more));
    assert_eq!(w(json!({"due": "2026-02-27"})), [" ordered"]);
    assert_eq!(w(json!({"due": "2026-02-30"})), ["/due date"]);
    // 10:00+02:00 is before 09:00Z although the text is greater.
    code::<t12::Invoice>(with(
        bill(),
        json!({"sent": "2026-03-01T10:00:00+02:00", "seen": "2026-03-01T09:00:00Z"}),
    ));
    assert_eq!(
        w(json!({"seen": "2026-03-01T10:00:00+02:00", "sent": "2026-03-01T09:00:00Z"})),
        [" ordered"]
    );
    // "9" < "10.00" although the text is greater; twenty digits stay exact.
    code::<t12::Invoice>(with(bill(), json!({"paid": "9"})));
    code::<t12::Invoice>(with(bill(), json!({"paid": "10"})));
    let big = |a: &str, b: &str| with(bill(), json!({"paid": a, "total": b}));
    code::<t12::Invoice>(big("99999999999999999999.98", "99999999999999999999.99"));
    assert_eq!(
        wrong::<t12::Invoice>(big("99999999999999999999.99", "99999999999999999999.98")),
        [" ordered"]
    );
    assert_eq!(w(json!({"total": 10.0})), ["/total wrong_kind"]);
    assert_eq!(w(json!({"total": "0"})), ["/total range"]);
    assert_eq!(w(json!({"total": "1e3"})), ["/total decimal"]);
}
#[test]
fn a_file_is_judged_by_what_it_is_and_a_link_when_it_is_there() {
    let png = [b"\x89PNG\r\n\x1a\n".to_vec(), vec![0; 100]].concat();
    let doc = |f: &File| with(bill(), json!({"scan": f.give()}));
    let i: t12::Invoice = code(doc(&File::inline("a.png", &png)));
    assert_eq!(i.scan.unwrap().body, Body::Inline(png.clone()));
    let bad = |f: File| wrong::<t12::Invoice>(doc(&f));
    assert_eq!(bad(File::inline("a.exe", b"MZ")), ["/scan file_kind"]);
    assert_eq!(bad(File::inline("a.png", b"MZ")), ["/scan file_kind"]);
    let said = File { mime: Some("image/png".into()), ..File::inline("a", b"MZ") };
    assert_eq!(bad(said), ["/scan file_is_something_else"]);
    // A link is right now, and the check says that it does not know yet.
    let url = "https://example.com/a.png?x=1";
    let form = &t12::Invoice::edition().form;
    let kinds = Kinds::core();
    let v = check(form, &kinds, doc(&File::link(url)).into()).unwrap();
    assert_eq!(v.report.maybe[0].code, "file_behind_a_link");
    let doc = v.ready().unwrap().tree().clone();
    let look = |bytes: Vec<u8>| {
        fetched(form, &doc, &mut |_| Some(Fetched { mime: None, bytes: bytes.clone() }))
            .into_iter()
            .map(|f| format!("{} {}", f.path, f.code))
            .collect::<Vec<_>>()
    };
    assert!(look(png.clone()).is_empty());
    assert_eq!(look(vec![0; 5_000_001]), ["/scan file_size"]);
    assert_eq!(look(b"<html>".to_vec()), ["/scan file_kind"]);
    assert_eq!(fetched(form, &doc, &mut |_| None)[0].code, "file_not_there");
}

// ---------- flat, computed arms
#[test]
fn c8_a_flat_group_has_no_level_and_keeps_its_rules() {
    let l: flat::List = code(json!({"folder": "a", "to": 50}));
    assert_eq!(l.page, flat::Page { from: 0, to: 50 });
    assert_eq!(
        wrong::<flat::List>(json!({"folder": "a", "from": 200})),
        [" ordered"]
    );
    assert_eq!(
        wrong::<flat::List>(json!({"folder": "a", "page": {"to": 7}})),
        ["/page unknown_field"]
    );
    assert_eq!(
        code::<flat::List>(json!({"folder": "a", "to": 7, "why_seven": "x"}))
            .why_seven
            .as_deref(),
        Some("x")
    );
    assert_eq!(
        flat::List::edition().form.root_keys(),
        ["folder", "from", "to", "why_seven"]
    );
}
#[test]
fn t4_as_computed_alternatives() {
    let c: tune::Chat = code(json!({"model": "o3", "tune": {"effort": "high"}}));
    assert_eq!(
        c.tune,
        tune::Tune::Thinking {
            effort: "high".into(),
            budget: None
        }
    );
    let c: tune::Chat = code(json!({"model": "gpt-5"}));
    assert_eq!(c.tune, tune::Tune::Sampling { temperature: 1.0 });
    // The model changes: the answers of the other arm lie aside and are not lost.
    let v = run::<tune::Chat>(json!({"model": "gpt-5", "tune": {"effort": "high"}})).unwrap();
    assert_eq!(v.report.aside, ["/tune/effort"]);
    assert_eq!(
        wrong::<tune::Chat>(json!({"model": "o3"})),
        ["/tune/effort required"]
    );
}

// ---------- S15
#[test]
fn s15_one_struct_for_create_change_and_output() {
    let mut old: contact::Contact =
        code(json!({"name": "Ann", "phone": "1", "stars": 5, "token": "t0ps3cret"}));
    let u: contact::Update = code(json!({"id": 7, "change": {
        "phone": {"mode": "clear"}, "stars": {"mode": "clear"}, "name": {"mode": "set", "value": "Bob"}}}));
    let parts: Vec<_> = u
        .change
        .parts()
        .map(|(k, v)| (k.to_owned(), v.map(Tree::json)))
        .collect();
    assert_eq!(
        parts,
        [
            ("/name".into(), Some(json!("Bob"))),
            ("/phone".into(), None),
            ("/stars".into(), None)
        ]
    );
    old = u.change.over(&old, &Kinds::core()).unwrap();
    assert_eq!(
        (
            old.name.as_str(),
            old.phone.as_deref(),
            old.stars,
            old.token.reveal()
        ),
        ("Bob", None, 1, "t0ps3cret")
    );
    let w = |c: Value| wrong::<contact::Update>(json!({"id": 7, "change": c}));
    // Nothing means "keep"; what must be there cannot be cleared; the limits of a field hold.
    assert!(
        code::<contact::Update>(json!({"id": 7, "change": {}}))
            .change
            .is_nothing()
    );
    assert_eq!(
        w(json!({"name": {"mode": "clear"}})),
        ["/change/name/mode not_an_option"]
    );
    assert_eq!(
        w(json!({"stars": {"mode": "set", "value": 9}})),
        ["/change/stars/value range"]
    );
    // A secret can be changed, and the draft does not show it.
    let r = run::<contact::Update>(
        json!({"id": "x", "change": {"token": {"mode": "set", "value": "hunter2"}}}),
    )
    .unwrap_err();
    assert!(!format!("{r:?}").contains("hunter2"));
    // The output has no secret, not in the form and not in the value.
    let form = lower(<Shown<contact::Contact>>::TY, 0, &[]).form;
    assert_eq!(form.root_keys(), ["name", "phone", "stars"]);
    let out = Shown(old).tree();
    assert_eq!(out.json(), json!({"name": "Bob", "stars": 1}));
    check(&form, &kinds(), out).unwrap();
}

// ---------- S12
#[test]
fn s12_labels_and_messages_in_two_languages() {
    let e = t12::Invoice::edition();
    let said: Translation = from_value(json!({
        "/issued": {"label": "Дата счёта"}, "/due": {"label": "Срок оплаты"}, "/scan": {"label": "Скан"}, "/nobody": {"label": "x"}})).unwrap();
    let (ru, open) = translate(&e.look, &said);
    assert!(
        open.contains(&"nobody is at /nobody".to_owned())
            && open.contains(&"/total label".to_owned()),
        "{open:?}"
    );
    let k = kinds();
    let d: Tree = with(bill(), json!({"due": "x", "scan": {"id": "b", "name": "a", "kind": "image/png", "size": 9_000_000}})).into();
    let r = check(&e.form, &k, d.clone()).unwrap_err();
    let all = |m: &Messages, look: &Look| {
        r.report
            .wrong
            .iter()
            .map(|f| m.say(&e.form, look, &d, f))
            .collect::<Vec<_>>()
    };
    let (en, rus) = (
        all(&Messages::english(), &e.look),
        all(&Messages::russian(), &ru),
    );
    println!("{en:#?}\n{rus:#?}");
    assert!(en[0].starts_with("Due on") && rus[0].starts_with("Срок оплаты"));
    // Every code that the core can say has a sentence in both.
    let codes = include_str!("../../core/src/check.rs").to_owned()
        + include_str!("../../core/src/kinds.rs")
        + include_str!("../../core/src/time.rs")
        + include_str!("../../core/src/decimal.rs")
        + include_str!("../../core/src/file.rs");
    let mut n = 0;
    for part in codes
        .split("Fault::new(\"")
        .skip(1)
        .chain(codes.split("wrong(&path, \"").skip(1))
        .chain(codes.split("wrong(path, \"").skip(1))
    {
        let c = part.split('"').next().unwrap();
        if c.contains(['\'', ' '])
            || c.starts_with("the_")
            || c == "not_a_shape_of_cells"
            || c == "no_pattern"
        {
            continue;
        } // a fault of a form, for its author
        n += 1;
        assert!(
            Messages::english().knows(c) && Messages::russian().knows(c),
            "{c}"
        );
    }
    assert!(n > 15, "{n}");
}

// ---------- T14
#[test]
fn t14_an_output_with_a_known_and_an_open_part() {
    let r: t14::Response = code(json!({"status": 200, "body": {"id": 1, "name": "x"}}));
    assert_eq!(r.body.more["name"], json!("x"));
    let f = &t14::Response::edition().form;
    assert!(matches!(f.reach("/body/id"), Reach::Known(n) if matches!(n.shape, Shape::Int { .. })));
    assert_eq!(f.reach("/body/nmae/deep"), Reach::Open);
    assert_eq!(f.reach("/stauts"), Reach::Nothing(Some("status")));
    // As the input of another step: the known part fits, the open part is said to be unsure.
    #[derive(Debug, Clone, PartialEq, nebula_form_derive::Form)]
    #[form(id = "next", unreleased)]
    struct Next {
        id: u64,
        name: String,
    }
    let Reach::Known(_) = f.reach("/body") else {
        panic!()
    };
    #[derive(Debug, Clone, PartialEq, nebula_form_derive::Form)]
    #[form(id = "body", unreleased)]
    struct Body {
        id: u64,
        #[ask(rest)]
        more: BTreeMap<String, Value>,
    }
    let p = plan(
        &kinds(),
        &Body::edition().form,
        &Next::edition().form,
        &Moves::default(),
        Goal::Connect,
    );
    println!("{:?}", p.gaps);
    assert_eq!(
        p.gaps
            .iter()
            .map(|g| (g.at.as_str(), g.code))
            .collect::<Vec<_>>(),
        [("/name", "perhaps_there")]
    );
}
