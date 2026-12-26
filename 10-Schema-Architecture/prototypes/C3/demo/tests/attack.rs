//! What the attackers and the judge have shown in round 1, against C2.
use demo::*;
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;
use std::time::Instant;

fn form(v: Value) -> Result<Form, Vec<Fault>> {
    form_in(v, &kinds())
}
fn form_in(v: Value, k: &Kinds) -> Result<Form, Vec<Fault>> {
    Form::from_json(&v)
        .map_err(|e| panic!("{e}"))
        .unwrap()
        .freeze(k)
}
fn codes(r: Result<Form, Vec<Fault>>) -> Vec<String> {
    r.map(|f| f.id())
        .unwrap_err()
        .iter()
        .map(|f| f.code.clone())
        .collect()
}
fn rec(asks: Value) -> Value {
    json!({"record": asks})
}
fn ask(key: &str, is: &str) -> Value {
    json!({"key": key, "shape": {"is": is}})
}
fn from(kind: Value) -> Tree {
    Tree::From(from_value(kind).unwrap())
}
fn expr(text: &str) -> Tree {
    from(json!({"kind": "expression", "text": text}))
}
fn lines(f: &Form, d: impl Into<Tree>) -> Vec<String> {
    check(f, &kinds(), d.into())
        .map(|v| v.report.lines())
        .unwrap_or_else(|r| r.lines())
}

// ---------- the meaning of a check
/// people 1, judge: `ordered` on two texts passed, on lists too.
#[test]
fn an_order_is_only_between_values_of_one_unit() {
    let two = |a: &str, b: &str| {
        let mut f = rec(json!([ask("a", a), ask("b", b)]));
        f["checks"] = json!([{"id": "ordered", "args": {"fields": ["/a", "/b"]}}]);
        form(f)
    };
    assert_eq!(
        codes(two("text", "text")),
        ["the_check_does_not_stand_here"]
    );
    assert_eq!(codes(two("int", "text")), ["the_check_does_not_stand_here"]);
    assert_eq!(
        lines(
            &two("int", "number").unwrap(),
            json!({"a": 9007199254740993i64, "b": 9007199254740992.0})
        ),
        [" ordered"]
    );
}
struct Fake(&'static str, u32, usize);
impl Kind for Fake {
    fn id(&self) -> &'static str {
        self.0
    }
    fn rev(&self) -> u32 {
        self.1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &[], on, &["text"])
    }
    fn check(&self, _: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let v = look.value()?;
        if v.as_str().is_some_and(|s| s.len() >= self.2) {
            Ok(())
        } else {
            Err(Fault::new("acme.code", json!({"said": v})).into())
        }
    }
    fn compare(&self, _: &Value, _: &Value) -> Fit {
        Fit::Fits
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(json!({}), "a code")
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        ["", "a", "abc", "abcd", "abcde", "abcdef"]
            .map(Value::from)
            .to_vec()
    }
}
/// machine 11: a stranger's kind took the core's `range`; two plugins took one name.
#[test]
fn a_foreign_kind_takes_nobodys_name() {
    let at = json!({"record": [{"key": "n", "shape": {"is": "int", "checks": [{"id": "range", "args": {"max": 5}}]}}]});
    let k = kinds().with(Fake("range", 1, 0));
    assert_eq!(codes(form_in(at.clone(), &k)), ["the_name_is_the_core's"]);
    assert_eq!(k.faults().len(), 1);
    assert_eq!(
        kinds().with(Fake("acme.iban", 1, 0)).faults()[0].code,
        "the_name_is_taken"
    );
    assert!(kinds().with(Fake("acme.iban", 2, 0)).faults().is_empty());
    // Even so the core's own stays in force.
    let f = form(at).unwrap();
    assert_eq!(
        check(&f, &k, json!({"n": 6}).into()).unwrap_err().lines(),
        ["/n range"]
    );
}
/// judge: `acme.code` was tightened from 3 to 5 under the same name, and nothing said so.
#[test]
fn a_check_that_changes_its_mind_is_seen() {
    let ed = |rev: u32| {
        rec(
            json!([{"key": "c", "shape": {"is": "text", "checks": [if rev == 1 { json!({"id": "acme.code", "args": {}}) } else { json!({"id": "acme.code", "rev": rev, "args": {}}) }]}}]),
        )
    };
    let old = kinds().with(Fake("acme.code", 1, 3));
    let f1 = form_in(ed(1), &old).unwrap();
    let sealed = old.witnesses(&f1);
    assert_eq!(
        (sealed.len(), sealed[0].yes.len(), sealed[0].no.len()),
        (1, 4, 2)
    );
    // Same name, other judgement: the sealed samples tell it.
    let sly = kinds().with(Fake("acme.code", 1, 5));
    assert_eq!(sly.broken_word(&sealed[0]), Some(json!("abc")));
    assert_eq!(old.broken_word(&sealed[0]), None);
    // The honest way: a second revision. The old one stays for the old form; the plan asks which.
    let both = kinds()
        .with(Fake("acme.code", 1, 3))
        .with(Fake("acme.code", 2, 5));
    let f2 = form_in(ed(2), &both).unwrap();
    assert_ne!(f1.id(), f2.id());
    let p = plan(&both, &f1, &f2, &Moves::default(), Goal::Upgrade);
    assert_eq!(
        p.gaps.iter().map(|g| g.code).collect::<Vec<_>>(),
        ["tighter"]
    );
    assert!(
        check(&f1, &both, json!({"c": "abc"}).into()).is_ok()
            && check(&f2, &both, json!({"c": "abc"}).into()).is_err()
    );
    // Not installed: never "fine".
    assert_eq!(codes(form_in(ed(2), &old)), ["unknown_check"]);
}
/// people 13, machine 14, admitted "arguments of checks are not judged".
#[test]
fn arguments_and_conditions_are_judged_when_the_form_is_made() {
    let one = |shape: Value| codes(form(rec(json!([{"key": "n", "shape": shape}]))));
    let c = |id: &str, args: Value, is: &str| {
        one(json!({"is": is, "checks": [{"id": id, "args": args}]}))
    };
    let bad = "the_check_does_not_stand_here";
    assert_eq!(c("pattern", json!({"re": "("}), "text"), [bad]);
    assert_eq!(c("pattern", json!({"regex": "a"}), "text"), [bad]);
    assert_eq!(c("length", json!({"max": 5}), "int"), [bad]);
    assert_eq!(c("range", json!({"max": "5"}), "int"), [bad]);
    let when = |cond: Value| {
        codes(form(rec(
            json!([{"key": "m", "shape": {"choice": ["a", "b"]}}, {"key": "n", "shape": {"is": "int"}, "when": cond}]),
        )))
    };
    assert_eq!(
        when(json!({"is": [{"path": "/m"}, ["c"]]})),
        ["compares_with_no_answer"]
    );
    // A word that nobody reads is not dropped in silence.
    for f in [
        json!({"is": "text", "maxx": 5}),
        json!({"is": "text", "list": {"is": "int"}}),
        json!({"record": [{"key": "a", "shape": {"is": "int"}, "wen": 1}]}),
    ] {
        assert!(Form::from_json(&f).is_err(), "{f}");
    }
}

// ---------- numbers
/// machine 5 and 6.
#[test]
fn numbers_are_exact_and_the_code_can_take_them() {
    let max = json!({"record": [{"key": "n", "shape": {"is": "number", "checks": [{"id": "range", "args": {"max": 9007199254740992i64}}]}}]});
    let f = form(max).unwrap();
    assert_eq!(lines(&f, json!({"n": 9007199254740993i64})), ["/n range"]);
    #[derive(Debug, Form)]
    #[form(id = "n", unreleased)]
    struct N {
        n: i64,
        five: u8,
        #[ask(when(five == 5u8))]
        why: Option<String>,
    }
    let f = &N::edition().form;
    assert_eq!(
        lines(f, json!({"n": 9223372036854775808u64, "five": 1})),
        ["/n range"]
    );
    // 5.0 is 5: for the condition, for the check and for the code.
    let v = check(f, &kinds(), json!({"n": 1, "five": 5.0, "why": "x"}).into()).unwrap();
    assert_eq!(v.report.aside, Vec::<String>::new());
    let n: N = v.ready().unwrap().take().unwrap();
    assert_eq!((n.n, n.five, n.why.as_deref()), (1, 5, Some("x")));
    assert_eq!(lines(f, json!({"n": 1.5, "five": 1})), ["/n wrong_kind"]);
}

// ---------- secrets
#[derive(Debug, Clone, PartialEq, Form)]
#[form(id = "two.secrets", unreleased)]
struct Two {
    name: String,
    bank: Secret,
    hook: Option<Secret>,
    #[ask(absent = vec![])]
    rows: Vec<Row1>,
}
#[derive(Debug, Clone, PartialEq, Form)]
struct Row1 {
    url: String,
    token: Secret,
}
/// machine 3, demand 1: whatever stands in the place of a secret, no draft and no report shows it.
#[test]
fn nothing_shows_a_secret_of_the_wrong_shape() {
    let f = &Two::edition().form;
    let odd = [
        json!(["hunter2", 5]),
        json!({"a": "hunter2"}),
        json!({"hunter2": 1}),
        json!([["hunter2"]]),
        json!({"mode": "hunter2"}),
        json!({"kind": "held", "id": "hunter2"}),
    ];
    for v in odd {
        for d in [
            json!({"name": "a", "bank": v}),
            json!({"name": 5, "bank": "x", "rows": [{"url": "u", "token": v}]}),
            json!({"name": "a", "bank": "x", "rows": {"token": v}}),
            json!({"name": "a", "bank": "x", "bnak": v}),
            json!([v]),
        ] {
            let r = check(f, &kinds(), d.clone().into()).unwrap_err();
            // The draft comes back sealed: it can be stored and shown (demand 1).
            assert!(
                !format!("{r:?} {}", r.draft.tree().json()).contains("hunter2"),
                "{d} {r:?}"
            );
            let kept = r
                .draft
                .stow(vec![], &mut Vault::new())
                .map(|s| s.to_json().to_string());
            assert!(!kept.unwrap().contains("hunter2"), "{d}");
        }
    }
    // An expression in the place of a secret may have the secret in its text.
    let mut d: Tree = json!({"name": "a", "bank": "x"}).into();
    d.put("/bank", expr("'hunter2'"));
    assert!(!format!("{:?}", check(f, &kinds(), d).unwrap_err()).contains("hunter2"));
}
fn stored(d: Value, vault: &mut Vault) -> Stored {
    check(&Two::edition().form, &kinds(), d.into())
        .unwrap()
        .draft()
        .clone()
        .stow(vec![], vault)
        .unwrap()
}
fn two(vault: &mut Vault) -> Stored {
    stored(
        json!({"name": "a", "bank": "s-bank", "hook": "s-hook", "rows": [{"url": "a", "token": "s-a"}, {"url": "b", "token": "s-b"}]}),
        vault,
    )
}
fn id_at(s: &Stored, path: &str) -> Tree {
    s.tree().unwrap().at(path).unwrap().clone()
}
/// judge: the id of `/bank` was written at `/hook` and opened there.
#[test]
fn a_secret_stays_at_its_place() {
    let (f, k, mut vault) = (&Two::edition().form, kinds(), Vault::new());
    let old = two(&mut vault);
    let mut edit = old.tree().unwrap();
    edit.put("/hook", id_at(&old, "/bank"));
    let NotSaved::Secret(at) = save(f, &k, &old, edit.clone(), &mut vault).unwrap_err() else {
        panic!()
    };
    assert_eq!(at, ["/hook"]);
    // Also when somebody writes the store by hand: it does not open.
    let sealed = check(f, &k, edit).unwrap().draft().clone();
    let mut by_hand = old.clone();
    (by_hand.data, by_hand.sources) = (sealed.tree().json(), sealed.tree().sources());
    assert_eq!(open(&by_hand, f, &k, &vault).unwrap_err(), ["/hook"]);
    // From a row to the root: no.
    let mut edit = old.tree().unwrap();
    edit.put("/bank", id_at(&old, "/rows/0/token"));
    assert!(
        matches!(save(f, &k, &old, edit, &mut vault), Err(NotSaved::Secret(p)) if p == ["/bank"])
    );
}
/// A row is deleted, a new one comes, rows change places: a token never lands in another row by itself.
#[test]
fn rows_move_and_their_secrets_with_them() {
    let (f, k, mut vault) = (&Two::edition().form, kinds(), Vault::new());
    let v1 = two(&mut vault);
    let mut edit = v1.tree().unwrap();
    let Some(Tree::List(rows)) = edit.at_mut("/rows") else {
        panic!()
    };
    rows.remove(0);
    rows.push(json!({"url": "c", "token": "s-c"}).into());
    let v2 = save(f, &k, &v1, edit, &mut vault).unwrap().stored;
    let token = |s: &Stored, vault: &Vault, i: usize| match open(s, f, &k, vault)
        .unwrap()
        .at(&format!("/rows/{i}/token"))
    {
        Some(Tree::Sealed(x)) => x.reveal().to_owned(),
        t => panic!("{t:?}"),
    };
    assert_eq!(
        (token(&v2, &vault, 0), token(&v2, &vault, 1)),
        ("s-b".into(), "s-c".into())
    );
    // The version that runs still opens its own, also after a collection that knows both.
    vault.sweep(&[&v1, &v2]);
    assert_eq!(token(&v1, &vault, 0), "s-a");
    // When nobody names it any more it is gone, and its name is never given again.
    vault.sweep(&[&v2]);
    assert_eq!(open(&v1, f, &k, &vault).unwrap_err(), ["/rows/0/token"]);
    let mut other = Vault::new();
    let a = other.lock(Secret::new("a"), "f", "/x");
    other.sweep(&[]);
    assert_ne!(other.lock(Secret::new("b"), "f", "/x"), a);
    // Taken back: no document opens with it, and the others keep theirs.
    let id = serde_json::to_value(&v2).unwrap()["sources"][0]["id"].as_str().unwrap().to_owned();
    assert!(open(&v2, f, &k, &vault).is_ok());
    assert!(vault.revoke(&id) && !vault.revoke(&id));
    assert_eq!(open(&v2, f, &k, &vault).unwrap_err().len(), 1);
}

// ---------- the ratchet (machine 12)
#[test]
fn an_old_mistake_does_not_block_a_small_change() {
    #[derive(Debug, Form)]
    #[form(id = "ratchet", unreleased, rule(ordered(from, to)))]
    struct R {
        title: String,
        from: i64,
        to: i64,
        n: Vec<N1>,
    }
    #[derive(Debug, Form)]
    struct N1 {
        #[ask(limit = 1..=5)]
        v: i64,
    }
    let (f, k, mut vault) = (&R::edition().form, kinds(), Vault::new());
    // It was written before the limit was tightened.
    let old = Stored {
        form: f.id(),
        data: json!({"title": "a", "from": 9, "to": 1, "n": [{"v": 7}, {"v": 2}]}),
        sources: vec![],
        kept: vec![],
    };
    let mut go = |d: Value| save(f, &k, &old, d.into(), &mut vault);
    let codes = |w: &[Finding]| {
        w.iter()
            .map(|f| format!("{} {}", f.path, f.code))
            .collect::<Vec<_>>()
    };
    let s = go(json!({"title": "b", "from": 9, "to": 1, "n": [{"v": 7}, {"v": 2}]})).unwrap();
    assert_eq!(codes(&s.warnings), ["/n/0/v range", " ordered"]);
    // Activation has no mercy: only `check` gives a `Valid`.
    assert_eq!(
        check(f, &k, s.stored.tree().unwrap())
            .unwrap_err()
            .lines()
            .len(),
        2
    );
    let fresh = |r: Result<Saved, NotSaved>| match r {
        Err(NotSaved::Wrong(w, _)) => codes(&w),
        r => panic!("{r:?}"),
    };
    assert_eq!(
        fresh(go(
            json!({"title": "a", "from": 9, "to": 2, "n": [{"v": 7}, {"v": 2}]})
        )),
        [" ordered"]
    );
    assert_eq!(
        fresh(go(
            json!({"title": "a", "from": 9, "to": 1, "n": [{"v": 8}, {"v": 2}]})
        )),
        ["/n/0/v range"]
    );
    assert_eq!(
        fresh(go(
            json!({"title": 5, "from": 9, "to": 1, "n": [{"v": 7}, {"v": 2}]})
        )),
        ["/title wrong_kind"]
    );
    // The row moved and is the same.
    assert_eq!(
        codes(
            &go(json!({"title": "a", "from": 9, "to": 1, "n": [{"v": 2}, {"v": 7}]}))
                .unwrap()
                .warnings
        ),
        ["/n/1/v range", " ordered"]
    );
}

// ---------- work
/// machine 1: a tag that is an expression opens every alternative, at every level.
#[test]
fn work_has_a_bound() {
    let deep = json!({"one_of": [{"tag": "leaf"}, {"tag": "a", "of": {"record": [{"key": "next", "shape": {"up": 2}}]}}, {"tag": "b", "of": {"record": [{"key": "next", "shape": {"up": 2}}]}}, {"tag": "c", "of": {"record": [{"key": "next", "shape": {"up": 2}}]}}]});
    let f = form(rec(json!([{"key": "x", "shape": deep}]))).unwrap();
    let mut seen = vec![];
    for depth in [4, 8, 12, 16, 20] {
        let mut t: Tree = json!({"mode": "leaf"}).into();
        for _ in 0..depth {
            t = Tree::Object(
                [
                    ("mode".to_owned(), expr("$in.m")),
                    (
                        "value".to_owned(),
                        Tree::Object([("next".to_owned(), t)].into()),
                    ),
                ]
                .into(),
            );
        }
        let at = Instant::now();
        let r = check(&f, &kinds(), Tree::Object([("x".to_owned(), t)].into()));
        let word = r.map(|_| "ok").unwrap_or_else(|r| {
            if r.report.wrong.iter().any(|f| f.code == "too_much_work") {
                "too much work"
            } else {
                "wrong"
            }
        });
        println!("depth {depth}: {word}, {:?}", at.elapsed());
        assert!(at.elapsed().as_millis() < 1500);
        seen.push(word);
    }
    // From B: while alternatives are open, one place is walked once per shape.
    assert_eq!(seen, ["ok"; 5]);
    // The bound itself: long lists of literals in every row.
    let words: Vec<_> = (0..4000).map(|i| format!("w{i}")).collect();
    let f = form(rec(json!([{"key": "rows", "shape": {"list": rec(json!([
        ask("a", "text"),
        {"key": "b", "shape": {"is": "text"}, "when": {"is": [{"path": "/a"}, words]}}
    ]))}}])))
    .unwrap();
    let rows = |n: usize| json!({"rows": vec![json!({"a": "w3999", "b": "x"}); n]});
    assert_eq!(lines(&f, rows(100)), Vec::<String>::new());
    assert_eq!(lines(&f, rows(3000)), [" too_much_work"]);
    let at = Instant::now();
    let mut wide = json!(1);
    for _ in 0..90 {
        wide = json!([wide])
    }
    let open = form(rec(json!([ask("o", "open")]))).unwrap();
    assert_eq!(lines(&open, json!({"o": wide})), Vec::<String>::new());
    let mut deep = json!(1);
    for _ in 0..200 {
        deep = json!([deep])
    }
    assert_eq!(lines(&open, json!({"o": deep})), [" too_large"]);
    assert_eq!(lines(&open, json!({"o": vec![0; 100_000]})), [" too_large"]);
    println!("large ones: {:?}", at.elapsed());
}
/// machine 18.
#[test]
fn a_key_that_stands_twice_is_refused() {
    let r =
        Stored::read(r#"{"form": "f:1", "data": {"limit": 5, "a": [{"limit": 1, "limit": 100}]}}"#)
            .unwrap_err();
    assert_eq!(
        (r[0].path.as_str(), r[0].code.as_str()),
        ("/data/a/0/limit", "key_twice")
    );
    assert_eq!(read_json("{\"a\": 1,}").unwrap_err()[0].code, "not_json");
    assert_eq!(
        read_json(r#"{"a": {"b": 1}, "c": {"b": 1}}"#).unwrap()["c"]["b"],
        json!(1)
    );
}

// ---------- the plan
fn gaps(a: Value, b: Value) -> Vec<String> {
    plan(
        &kinds(),
        &form(a).unwrap(),
        &form(b).unwrap(),
        &Moves::default(),
        Goal::Upgrade,
    )
    .gaps
    .iter()
    .map(|g| format!("{} {} {:?}", g.at, g.code, g.harm))
    .collect()
}
/// people 9: `breaks = ".."` let a secret become a text. The text stays closed, whatever anyone says.
#[test]
fn a_secret_never_becomes_a_text() {
    let a = rec(json!([ask("t", "secret"), ask("n", "text")]));
    let b = rec(json!([ask("t", "text"), ask("n", "text")]));
    assert_eq!(gaps(a.clone(), b.clone()), ["/t secret_would_show Breaks"]);
    let p = plan(
        &kinds(),
        &form(a).unwrap(),
        &form(b).unwrap(),
        &Moves::default(),
        Goal::Upgrade,
    );
    let old = Tree::Object(
        [
            ("t".to_owned(), Tree::Sealed(Secret::new("hunter2"))),
            ("n".to_owned(), json!("x").into()),
        ]
        .into(),
    );
    let (t, kept) = p.apply(&kinds(), old, vec![]).unwrap();
    assert!(!format!("{} {kept:?}", t.json()).contains("hunter2"));
    assert_eq!(
        lines(&p.to, t),
        ["/t required"],
        "it has to be asked for again"
    );
}
/// machine, admitted: a rename that nobody wrote down, under a wider shape.
#[test]
fn a_forgotten_rename_is_asked_about() {
    let a = rec(json!([{"key": "path", "shape": {"is": "text"}, "absent": "nothing"}]));
    let b = rec(
        json!([{"key": "path", "shape": {"is": "open"}, "absent": "nothing"}, {"key": "url", "shape": {"is": "text"}, "absent": "nothing"}]),
    );
    assert_eq!(gaps(a, b), ["/path perhaps_renamed Meaning"]);
}
/// machine, admitted: `fixed` did not cover what is below.
#[test]
fn fixed_covers_what_is_below() {
    let f = form(rec(
        json!([{"key": "o", "shape": {"record": [ask("x", "int")], "fixed": true}}]),
    ))
    .unwrap();
    let mut d: Tree = json!({"o": {"x": 1}}).into();
    d.put("/o/x", expr("1"));
    assert_eq!(lines(&f, d), ["/o/x no_expression"]);
}

// ---------- the shelf (nobody has tried it in round 1)
fn payout_running() -> (Shelf, Stored, Vault) {
    let (k, mut shelf, mut vault) = (kinds(), Shelf::default(), Vault::new());
    let past = payout::Payout::chain();
    shelf.chain(past);
    shelf.chain(&[
        past.last().unwrap().clone(),
        payout::Payout::edition().clone(),
    ]);
    let old = &past[0];
    let mut d: Tree = json!({"subject": "Oct", "preview": "yes", "db": null, "auth": {"mode": "bearer", "value": {"token": "hunter2"}},
        "lines": [{"iban": "DE89370400440532013000", "amount": 1.0}]}).into();
    d.put(
        "/db",
        from(json!({"kind": "use", "id": "main", "of": "postgres.database"})),
    );
    d.put("/rich", expr("$in.rich"));
    let v = check(&old.form, &k, d).map_err(|r| r.lines()).unwrap();
    let s = v.draft().clone().stow(vec![], &mut vault).unwrap();
    (shelf, s, vault)
}
/// The document is upgraded: its expression still speaks the old form. Then the old form is lost.
#[test]
fn the_shelf_is_emptied_in_the_middle_of_a_run() {
    let k = kinds();
    let (mut shelf, old, mut vault) = payout_running();
    let to = shelf.put(&payout::Payout::edition().form);
    let now = upgrade(&shelf, &k, &old, &to, &mut vault).unwrap();
    println!(
        "{:?} {}",
        now.gaps
            .iter()
            .map(|g| format!("{} {}", g.at, g.code))
            .collect::<Vec<_>>(),
        now.stored.to_json()
    );
    let doc = now.stored;
    assert_eq!(
        doc.forms().len(),
        2,
        "today's and the one that the expression speaks"
    );
    // 1. Before the start: a shelf without the old form starts nothing, and names what it misses.
    let mut bare = Shelf::default();
    bare.put(&payout::Payout::edition().form);
    let missing = bare.pack(&doc).unwrap_err();
    assert_eq!(missing.into_iter().collect::<Vec<_>>(), [old.form.clone()]);
    // 2. Packed before the start; then the shelf burns down. The worker has another process.
    let bytes = json!(shelf.pack(&doc).unwrap()).to_string();
    println!(
        "pack: {} bytes, document {} bytes",
        bytes.len(),
        doc.to_json().to_string().len()
    );
    drop(shelf);
    let mut k2 = kinds();
    let pack: Pack = nebula_form::serde_json::from_str(&bytes).unwrap();
    let (mine, doc2) = pack.unpack(&mut k2).unwrap();
    let f = &payout::Payout::edition().form;
    let v = check(f, &k2, open(&doc2, f, &k2, &vault).unwrap())
        .map_err(|r| r.lines())
        .unwrap();
    let r = settle_moved(
        &mine,
        f,
        &k2,
        &v,
        &BTreeMap::from([("/format".to_owned(), json!(true))]),
    )
    .map_err(|r| r.lines())
    .unwrap();
    let p: payout::Payout = r.take().unwrap();
    println!("{:?}", p.format);
    assert!(matches!(p.auth, t3::Auth::Bearer { token } if token.reveal() == "hunter2"));
    // 3. Without a pack the same step fails with a word and does not guess.
    let r = settle_moved(
        &bare,
        f,
        &k,
        &v,
        &BTreeMap::from([("/format".to_owned(), json!(true))]),
    )
    .unwrap_err();
    println!("{:?}", r.lines());
    assert!(r.report.wrong.iter().all(|w| w.path == "/format"));
}
/// An import brings a form that lies: under another name, not sound, or packed and changed after.
#[test]
fn an_import_cannot_lie_about_a_form() {
    let k = kinds();
    let (shelf, old, _) = payout_running();
    let real = shelf.form(&old.form).unwrap().to_json();
    let mut other = Shelf::default();
    // The secret is said to be a text, so that an editor would show it.
    let lie: Value =
        nebula_form::serde_json::from_str(&real.to_string().replace("\"secret\"", "\"text\""))
            .unwrap();
    let e = other.take_in(&k, &old.form, &lie).unwrap_err();
    assert!(e.starts_with(&format!("it says {}", old.form)), "{e}");
    assert!(other.take_in(&k, "f:1", &json!({"record": [{"key": "a", "shape": {"is": "text", "checks": [{"id": "range", "args": {}}]}}]})).unwrap_err().starts_with("not sound"));
    assert_eq!(other.take_in(&k, &old.form, &real).unwrap(), old.form);
    let mut pack = json!(shelf.pack(&old).unwrap());
    pack["forms"][&old.form] = lie;
    assert!(
        from_value::<Pack>(pack)
            .unwrap()
            .unpack(&mut kinds())
            .err()
            .unwrap()
            .ends_with("is not its content")
    );
}
/// Collected for ever. What can still be seen, and who can repair it.
#[test]
fn a_value_whose_form_is_lost() {
    let k = kinds();
    let (_, old, vault) = payout_running();
    let empty = Shelf::default();
    assert_eq!(empty.needed(&old).1.len(), 1);
    // Every value could be a secret: places and sorts only.
    let see = format!("{:?}", outline(&old));
    assert!(
        see.contains("/lines/0/iban")
            && see.contains("a component or a secret")
            && !see.contains("DE89")
            && !see.contains("Oct")
    );
    // A person says "read it as this form". It must be right there.
    let r = adopt(&empty, &k, &old, &payout::Payout::edition().form).unwrap_err();
    assert!(
        r.lines().iter().any(|l| l.ends_with("unknown_field")),
        "{:?}",
        r.lines()
    );
    let near = payout::Payout::chain()[0].form.clone();
    let mut twin = near.to_json();
    twin["era"] = json!(77); // the same questions under another name
    let twin = Form::from_json(&twin).unwrap().freeze(&k).unwrap();
    assert_ne!(twin.id(), near.id());
    let a = adopt(&empty, &k, &old, &twin)
        .map_err(|r| r.lines())
        .unwrap();
    // The secrets were bound to the lost form: they have to be written again. Nobody can use
    // "adopt" to read them under a form of his own.
    assert_eq!(
        open(&a, &twin, &k, &vault).unwrap_err(),
        ["/auth/value/token"]
    );
    // While the true form is here nobody may adopt.
    let mut has = Shelf::default();
    has.put(&near);
    assert_eq!(
        adopt(&has, &k, &old, &twin).unwrap_err().lines(),
        [" its_form_is_here"]
    );
}
/// judge: `preflight` told only what breaks. A change of meaning is told too, unless its author has explained it.
#[test]
fn preflight_tells_a_change_of_meaning() {
    #[derive(Debug, Form)]
    #[form(id = "m", unreleased)]
    struct Before {
        kind: bool,
        limit: Option<u32>,
    }
    #[derive(Debug, Form)]
    #[form(id = "m", unreleased)]
    struct After {
        kind: bool,
        #[ask(when(kind == true))]
        limit: Option<u32>,
    }
    impl Rooted for Now {
        const ID: &'static str = "m";
        fn edition() -> &'static Edition {
            After::edition()
        }
        fn chain() -> &'static [Edition] {
            std::slice::from_ref(Before::edition())
        }
    }
    struct Now(After);
    impl Ask for Now {
        const TY: Ty = After::TY;
        const ABSENT: Absence = After::ABSENT;
        fn take(v: Option<Tree>) -> Result<Self, Broken> {
            After::take(v).map(Now)
        }
        fn tree(&self) -> Tree {
            self.0.tree()
        }
    }
    let told: Vec<_> = preflight::<Now>(&kinds())
        .into_iter()
        .map(|(_, g)| (g.at, g.code, g.harm))
        .collect();
    assert_eq!(
        told,
        [("/limit".to_owned(), "other_condition", Harm::Meaning)]
    );
}
/// My own: the form may come from outside (T13, an import). Many terms, read in every row.
#[test]
fn a_condition_cannot_be_a_bomb() {
    let c: Vec<Value> = (0..3000)
        .map(|n| json!({"not": {"is": [{"up": 1, "path": "/a"}, [n + 2]]}}))
        .collect();
    let f = form(json!({"record": [ask("a", "int"), {"key": "l", "shape": {"list": {"record": [{"key": "x", "shape": {"is": "int"}, "when": {"all": c}}]}}}]})).unwrap();
    let rows = |n: usize| json!({"a": 1, "l": vec![json!({"x": 1}); n]});
    assert_eq!(lines(&f, rows(3)), Vec::<String>::new());
    let at = Instant::now();
    assert_eq!(lines(&f, rows(9000)), [" too_much_work"]);
    println!("27 million questions: {:?}", at.elapsed());
    assert!(at.elapsed().as_millis() < 1500);
}
/// My own: a pattern that is dear to build, a rule over many rows, a long list of answers.
#[test]
fn rules_and_patterns_are_no_bombs() {
    let dear = "\\w{4}[a-f]";
    let time = |what: &str, f: &Form, d: Value, want: &[&str]| {
        let at = Instant::now();
        assert_eq!(lines(f, d), want, "{what}");
        println!("{what}: {:?}", at.elapsed());
        assert!(at.elapsed().as_millis() < 1500, "{what}");
    };
    let row =
        |shape: Value| json!({"list": {"record": [{"key": "t", "shape": {"is": "text"}}, shape]}});
    let when = |c: Value| {
        rec(
            json!([{"key": "l", "shape": row(json!({"key": "x", "absent": "nothing", "shape": {"is": "int"}, "when": c}))}]),
        )
    };
    let f = form(when(json!({"matches": [{"path": "/t"}, dear]}))).unwrap();
    time(
        "a dear pattern in a condition",
        &f,
        json!({"l": vec![json!({"t": "abc"}); 6000]}),
        &[],
    );
    let many: Vec<Value> = (0..5000).map(|n| json!(format!("o{n}"))).collect();
    let f = form(when(json!({"is": [{"path": "/t"}, many]}))).unwrap();
    time(
        "a long list of answers",
        &f,
        json!({"l": vec![json!({"t": "abc"}); 6000]}),
        &[" too_much_work"],
    );
    let f = form(rec(json!([{"key": "l", "shape": {"list": {"record": [ask("t", "text")]}, "checks": [{"id": "unique_by", "args": {"fields": ["/t"]}}]}}]))).unwrap();
    let rows: Vec<Value> = (0..9000).map(|n| json!({"t": format!("{n}")})).collect();
    time("9000 rows that must differ", &f, json!({"l": rows}), &[]);
    let huge = form(rec(
        json!([{"key": "t", "shape": {"is": "text", "checks": [{"id": "pattern", "args": {"re": "((a{100}){100}){100}"}}]}}]),
    ));
    assert_eq!(codes(huge), ["the_check_does_not_stand_here"]);
}
