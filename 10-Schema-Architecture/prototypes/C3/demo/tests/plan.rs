//! The judge's question, by hand: reused name, skipped release, many-to-one, rows, unions. The
//! same law on random forms is `core/src/law.rs`.
use demo::{kinds, payout::Payout, t1::RequestInput};
use nebula_form::serde_json::{Value, json};
use nebula_form::*;
use std::collections::BTreeMap;

fn form(v: Value) -> Form {
    Form::from_json(&v).unwrap().freeze(&kinds()).unwrap()
}
fn moves(v: Value) -> Moves {
    nebula_form::serde_json::from_value(v).unwrap()
}
fn codes(p: &Plan) -> Vec<String> {
    p.gaps
        .iter()
        .map(|g| format!("{} {}", g.at, g.code))
        .collect()
}
fn up(p: &Plan, doc: Value, kept: Vec<Kept>) -> (Value, Vec<Kept>) {
    let (t, k) = p.apply(&kinds(), doc.into(), kept).unwrap();
    (t.json(), k)
}

#[test]
fn a_reused_name() {
    let k = kinds();
    let old = form(json!({"record": [{"key": "a", "shape": {"is": "text"}}]}));
    // `a` is called `b`, and somebody new is called `a` and must be answered.
    let new = form(
        json!({"record": [{"key": "b", "shape": {"is": "text"}}, {"key": "a", "shape": {"is": "text"}}]}),
    );
    let said = moves(json!({"takes": [{"from": "/a", "to": "/b"}]}));
    assert_eq!(
        codes(&plan(&k, &old, &new, &said, Goal::Upgrade)),
        ["/a no_answer"]
    );
    // With a meaning for the old nodes there is no gap, and `a` is not the old `a`.
    let new = form(json!({"record": [{"key": "b", "shape": {"is": "text"}},
        {"key": "a", "absent": {"means": "new"}, "shape": {"is": "text"}}]}));
    let p = plan(&k, &old, &new, &said, Goal::Upgrade);
    assert!(p.is_clean());
    let (doc, _) = up(&p, json!({"a": "x"}), vec![]);
    assert_eq!(doc, json!({"b": "x"}));
    let all = check(&new, &k, doc.into()).unwrap().ready().unwrap();
    assert_eq!(all.tree().json(), json!({"a": "new", "b": "x"}));
}
#[test]
fn a_skipped_release_needs_no_old_words() {
    let k = kinds();
    let one = |key: &str, max: i64, absent: i64| {
        form(
            json!({"record": [{"key": key, "absent": {"means": absent}, "shape": {"is": "int", "checks": [{"id": "range", "args": {"min": 1, "max": max}}]}}]}),
        )
    };
    let (a, b, c) = (
        one("max_attempts", 10, 3),
        one("attempts", 5, 4),
        one("tries", 10, 5),
    );
    let step = |from: &str, to: &str| moves(json!({"takes": [{"from": from, "to": to}]}));
    let e = |form: &Form, moves| Edition {
        form: form.clone(),
        look: Look::new(),
        moves,
        faults: vec![],
        words: vec![],
    };
    let mut shelf = Shelf::default();
    shelf.chain(&[
        e(&a, Moves::default()),
        e(&b, step("/max_attempts", "/attempts")),
        e(&c, step("/attempts", "/tries")),
    ]);
    // The middle release was tighter. A node that jumps over it is judged by the last form only.
    let p = shelf.plan(&k, &a.id(), &c.id()).unwrap();
    assert!(p.is_clean());
    assert_eq!(
        up(&p, json!({"max_attempts": 9}), vec![]).0,
        json!({"tries": 9})
    );
    // Absent meant 3 where it was absent, whatever it meant in between.
    assert_eq!(up(&p, json!({}), vec![]).0, json!({"tries": 3}));
    assert_eq!(
        codes(&shelf.plan(&k, &a.id(), &b.id()).unwrap()),
        ["/attempts tighter"]
    );
}
#[test]
fn many_to_one_and_back() {
    let k = kinds();
    let pick = |o: Value| form(json!({"record": [{"key": "f", "shape": {"choice": o}}]}));
    let (a, b) = (
        pick(json!(["markdown", "md", "txt"])),
        pick(json!(["md", "txt"])),
    );
    let m = moves(
        json!({"takes": [{"from": "/f", "to": "/f", "table": [["markdown", "md"], ["md", "md"]]}]}),
    );
    let there = plan(&k, &a, &b, &m, Goal::Upgrade);
    assert!(there.is_clean());
    let (doc, kept) = up(&there, json!({"f": "markdown"}), vec![]);
    assert_eq!((&doc, kept.len()), (&json!({"f": "md"}), 1));
    // The way back is not silent, and the kept spelling decides it.
    let back = plan(&k, &b, &a, &m.back(), Goal::Upgrade);
    assert_eq!(codes(&back), ["/f one_to_many"]);
    assert_eq!(up(&back, doc, kept.clone()).0, json!({"f": "markdown"}));
    // Somebody chose `txt` in the meantime: the kept word does not come back.
    assert_eq!(up(&back, json!({"f": "txt"}), kept).0, json!({"f": "txt"}));
}
#[test]
fn a_forgotten_or_mistyped_old_path() {
    let k = kinds();
    let (a, b) = (RequestInput::edition(), Payout::edition());
    let new =
        form(json!({"record": [{"key": "tries", "absent": {"means": 3}, "shape": {"is": "int"}}]}));
    let old = form(
        json!({"record": [{"key": "max_attempts", "absent": {"means": 3}, "shape": {"is": "int"}}]}),
    );
    assert_eq!(
        codes(&plan(&k, &old, &new, &Moves::default(), Goal::Upgrade)),
        ["/max_attempts left_over"]
    );
    let typo = moves(json!({"takes": [{"from": "/max_attemps", "to": "/tries"}]}));
    assert_eq!(
        codes(&plan(&k, &old, &new, &typo, Goal::Upgrade)),
        ["/tries no_such_old_place", "/max_attempts left_over"]
    );
    assert!(
        a.admit(&k).is_empty() && b.admit(&k).is_empty(),
        "{:?}",
        b.admit(&k)
    );
}

fn node_2026() -> Stored {
    nebula_form::serde_json::from_value(json!({
        "form": Payout::chain()[0].form.id(),
        "data": {"db": null, "subject": "October", "rich": null, "preview": "yes",
            "lines": [{"iban": "DE89370400440532013000", "amount": 10.5},
                      {"iban": null, "amount": 3.0, "speed": "standard", "reason": "stale"}],
            "auth": {"mode": "bearer", "value": {"token": null}}},
        "sources": [
            {"kind": "use", "path": "/db", "id": "main", "of": "postgres.database"},
            {"kind": "expression", "path": "/rich", "text": "$input.rich"},
            {"kind": "expression", "path": "/lines/1/iban", "text": "$input.iban"},
            {"kind": "held", "path": "/auth/value/token", "id": "s1"}]
    }))
    .unwrap()
}
#[test]
fn the_mixed_form_goes_over() {
    let k = kinds();
    let mut shelf = Shelf::default();
    shelf.chain(Payout::chain());
    // Today's form is not sealed yet, so it is put beside its past.
    let now = Payout::edition();
    let all: Vec<Edition> = Payout::chain()
        .iter()
        .cloned()
        .chain([now.clone()])
        .collect();
    shelf.chain(&all);
    let old = node_2026();
    let to = now.form.id();
    let p = shelf.plan(&k, &old.form, &to).unwrap();
    assert_eq!(p.gaps, []);
    let mut vault = Vault::new();
    vault.lock(Secret::new("tok"), &old.form, "/auth/bearer/token");
    let moved = upgrade(&shelf, &k, &old, &to, &mut vault).unwrap();
    let (new, valid) = (moved.stored, moved.now.unwrap());
    println!(
        "{}",
        nebula_form::serde_json::to_string_pretty(&new).unwrap()
    );
    assert_eq!(new.data["attempts"], 3);
    assert_eq!(new.data["message"]["title"], "October");
    assert_eq!(new.data["lines"][1]["account"], Value::Null);
    // The old expression answers the old question; its result is moved.
    let results = BTreeMap::from([
        ("/format".to_owned(), json!(true)),
        (
            "/lines/1/account".to_owned(),
            json!("DE02120300000000202051"),
        ),
    ]);
    let ready = settle_moved(&shelf, &now.form, &k, &valid, &results).unwrap();
    assert!(
        ready.take::<Payout>().is_err(),
        "the secret is still closed"
    );
    // The vault is opened just before the run; the token has followed the plan to its new form.
    let valid = check(&now.form, &k, open(&new, &now.form, &k, &vault).unwrap()).unwrap();
    let code: Payout = settle_moved(&shelf, &now.form, &k, &valid, &results)
        .unwrap()
        .take()
        .unwrap();
    assert_eq!(code.format, demo::payout::Format::Html);
    assert_eq!((code.attempts, code.lines[1].reason.clone()), (3, None));
    // The older build reads what the newer one wrote, or says why not.
    let back = shelf.plan(&k, &to, &old.form).unwrap();
    println!("back: {:?}", codes(&back));
    let (t, _) = back
        .apply(&k, new.tree().unwrap(), new.kept.clone())
        .unwrap();
    println!("{}", t.json());
    assert_eq!(t.json()["preview"], "yes");
    assert_eq!(t.json()["subject"], "October");
}
#[test]
fn a_tighter_limit_and_a_new_default() {
    let k = kinds();
    let http = &RequestInput::edition().form;
    let mut v = http.to_json();
    let ask = v["record"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["key"] == "max_attempts")
        .unwrap();
    ask["shape"]["checks"][0]["args"]["max"] = json!(5);
    ask["absent"] = json!({"means": 5});
    let new = form(v);
    let m = Moves {
        breaks: BTreeMap::from([("/max_attempts".into(), "the provider allows 5".into())]),
        ..Moves::default()
    };
    let p = plan(&k, http, &new, &m, Goal::Upgrade);
    println!("{}", json!(p.gaps));
    assert_eq!(codes(&p), ["/max_attempts tighter"]);
    // S3: who said nothing keeps 3. S2: who said 8 is told, and nobody else.
    let nodes = [
        json!({"path": "/a"}),
        json!({"path": "/b", "max_attempts": 8}),
    ];
    let verdicts: Vec<_> = nodes
        .iter()
        .map(|n| {
            let doc = up(&p, n.clone(), vec![]).0;
            (
                doc["max_attempts"].clone(),
                check(&new, &k, doc.into())
                    .map(|_| ())
                    .map_err(|r| r.lines()),
            )
        })
        .collect();
    assert_eq!(
        verdicts,
        [
            (json!(3), Ok(())),
            (json!(8), Err(vec!["/max_attempts range".to_owned()]))
        ]
    );
}
#[test]
fn output_to_input() {
    let k = kinds();
    let out = form(
        json!({"record": [{"key": "account", "shape": {"is": "text"}}, {"key": "amount", "shape": {"is": "int"}}, {"key": "extra", "shape": {"is": "bool"}}]}),
    );
    let inp = form(
        json!({"record": [{"key": "account", "shape": {"is": "text", "checks": [{"id": "acme.iban", "args": {}}]}},
        {"key": "amount", "shape": {"is": "number"}}, {"key": "note", "absent": "nothing", "shape": {"is": "text"}}]}),
    );
    let p = plan(&k, &out, &inp, &Moves::default(), Goal::Connect);
    println!("{}", json!(p.gaps));
    assert_eq!(codes(&p), ["/account tighter"]);
    // Without the stranger's crate nobody says "fits".
    let p = plan(&Kinds::core(), &out, &inp, &Moves::default(), Goal::Connect);
    assert_eq!(codes(&p), ["/account cannot_say"]);
}
/// S9: the columns that a person saw are a form too.
#[test]
fn columns_have_changed() {
    let k = kinds();
    let sheet = |c: &[&str]| {
        form(
            json!({"record": c.iter().map(|c| json!({"key": c, "absent": "nothing", "shape": {"is": "text"}})).collect::<Vec<_>>()}),
        )
    };
    let p = plan(
        &k,
        &sheet(&["Name", "Amount"]),
        &sheet(&["Name", "Total"]),
        &Moves::default(),
        Goal::Upgrade,
    );
    assert_eq!(codes(&p), ["/Amount left_over"]);
}
#[test]
fn forms_that_contain_themselves() {
    let k = kinds();
    let q = &demo::t7::Query::edition().form;
    assert!(plan(&k, q, q, &Moves::default(), Goal::Upgrade).is_clean());
    // `column` is called `field` at every depth; one move says it.
    let text = q.to_json().to_string().replace("\"column\"", "\"field\"");
    let new = form(nebula_form::serde_json::from_str(&text).unwrap());
    let m = moves(json!({"takes": [{"from": "/filter/test/column", "to": "/filter/test/field"}]}));
    let p = plan(&k, q, &new, &m, Goal::Upgrade);
    assert_eq!(codes(&p), [""; 0]);
    let test = |key: &str| json!({"mode": "test", "value": {key: "a", "op": "eq", "value": 1}});
    let deep = |key: &str| json!({"filter": {"mode": "all", "value": {"of": [test(key), {"mode": "not", "value": {"of": test(key)}}]}}});
    assert_eq!(up(&p, deep("column"), vec![]).0, deep("field"));
}

/// The test of every plugin, one line per form.
#[test]
fn preflight_finds_nothing() {
    assert_eq!(preflight::<Payout>(&kinds()), []);
    assert_eq!(preflight::<RequestInput>(&kinds()), []);
}
/// S4: a text becomes a secret, and a secret becomes a text.
#[test]
fn a_field_becomes_a_secret() {
    let k = kinds();
    let one = |shape: Value| form(json!({"record": [{"key": "token", "shape": shape}]}));
    let (plain, fixed, secret) = (
        one(json!({"is": "text"})),
        one(json!({"is": "text", "by_hand": true})),
        one(json!({"is": "secret"})),
    );
    let go = |a: &Form, b: &Form| plan(&k, a, b, &Moves::default(), Goal::Upgrade);
    // Only a document that computes the token has a problem.
    let p = go(&plain, &secret);
    assert_eq!(
        (codes(&p), p.gaps[0].harm),
        (
            vec![
                "/token no_expression_any_more".into(),
                "/token no_data_any_more".into()
            ],
            Harm::Computed
        )
    );
    assert!(go(&fixed, &secret).is_clean());
    let (t, _) = p.apply(&k, json!({"token": "abc"}).into(), vec![]).unwrap();
    let v = check(&secret, &k, t).unwrap();
    let mut vault = Vault::new();
    let s = v.draft().clone().stow(vec![], &mut vault).unwrap();
    let back = open(&s, &secret, &k, &vault).unwrap();
    assert!(
        !s.to_json().to_string().contains("abc")
            && matches!(back.at("/token"), Some(Tree::Sealed(s)) if s.reveal() == "abc")
    );
    // The other direction is never clean: the text of a sealed value is not for showing.
    assert_eq!(codes(&go(&secret, &plain)), ["/token secret_would_show"]);
}
