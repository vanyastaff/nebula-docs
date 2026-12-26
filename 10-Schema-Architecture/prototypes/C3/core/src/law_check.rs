//! The law of `check`, tried on random forms and spoiled documents.
//! (1) What the code gets is a state that the form allows. (2) No draft, proof, report or stored
//! document shows a text that can be a secret. (3) A stored draft reads the same again.
//! The judge here is a second one: it knows only the clean value, not the document or the walk.
use crate::law::*;
use crate::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The clean value as JSON; a secret is a word that nobody else says.
fn plain(t: &Tree) -> Value {
    match t {
        Tree::Leaf(v) => v.clone(),
        Tree::List(l) => l.iter().map(plain).collect(),
        Tree::Object(o) => Value::Object(o.iter().map(|(k, t)| (k.clone(), plain(t))).collect()),
        Tree::Sealed(s) if s.reveal().is_empty() => json!(""),
        Tree::Sealed(_) => json!("\u{1}sealed"),
        Tree::From(_) => json!("\u{1}source"),
    }
}
fn at<'v>(v: &'v Value, path: &str) -> Option<&'v Value> {
    v.pointer(path).filter(|v| !v.is_null())
}
fn holds(c: &Cond, scopes: &[&Value]) -> bool {
    let read = |r: &Read| at(scopes[scopes.len() - 1 - r.up], &r.path);
    match c {
        Cond::Is(r, vs) => read(r).is_some_and(|v| vs.contains(v.get("mode").unwrap_or(v))),
        Cond::Matches(r, re) => read(r)
            .and_then(Value::as_str)
            .is_some_and(|s| regex::Regex::new(re).unwrap().is_match(s)),
        Cond::Order(r, than, x) => read(r).is_some_and(|v| {
            let (v, x) = (v.as_f64().unwrap(), x.as_f64().unwrap());
            match than {
                Than::Gt => v > x,
                Than::Gte => v >= x,
                Than::Lt => v < x,
                Than::Lte => v <= x,
            }
        }),
        Cond::Given(r) => read(r).is_some(),
        Cond::Not(c) => !holds(c, scopes),
        Cond::All(cs) => cs.iter().all(|c| holds(c, scopes)),
        Cond::Any(cs) => cs.iter().any(|c| holds(c, scopes)),
        Cond::Lost => false,
    }
}
fn owed(a: &Slot, scopes: &[&Value]) -> bool {
    match &a.absent {
        Absent::MustWhen(c) => holds(c, scopes),
        a => *a != Absent::Nothing,
    }
}
/// Why the form forbids this state, if it does.
fn forbids<'v>(
    f: &Form,
    n: At,
    v: &'v Value,
    scopes: &mut Vec<&'v Value>,
    group: bool,
) -> Option<String> {
    let node = f.node(n);
    let whole = |v: &Value| v.as_i64().map(i128::from).or(v.as_u64().map(i128::from));
    let ok = match &node.shape {
        Shape::Text => v.is_string() && *v != "\u{1}sealed",
        Shape::Int => whole(v).is_some(),
        Shape::Number => v.is_number(),
        Shape::Bool => v.is_boolean(),
        Shape::Secret => *v == "\u{1}sealed" || *v == "",
        Shape::Choice(c) => c.iter().any(|c| v == c),
        Shape::List(_) => v.is_array(),
        Shape::Map(_) | Shape::Record(_) | Shape::OneOf(_) => v.is_object(),
        _ => true,
    };
    if !ok {
        return Some(format!("{v} is no {}", plain_name(&node.shape)));
    }
    for c in &node.checks {
        let field =
            |r: &Value, p: &Value| r.pointer(p.as_str().unwrap()).cloned().unwrap_or_default();
        let names = c.args["fields"].as_array();
        let broken = match c.id.as_str() {
            "range" => whole(&c.args["min"]) > whole(v) || whole(&c.args["max"]) < whole(v),
            "ordered" => {
                let all: Vec<_> = names
                    .unwrap()
                    .iter()
                    .filter_map(|p| whole(&field(v, p)))
                    .collect();
                all.windows(2).any(|w| w[0] > w[1])
            }
            "unique_by" => {
                let rows: Vec<String> = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| {
                        json!(
                            names
                                .unwrap()
                                .iter()
                                .map(|p| field(r, p))
                                .collect::<Vec<_>>()
                        )
                        .to_string()
                    })
                    .collect();
                rows.iter().collect::<BTreeSet<_>>().len() != rows.len()
            }
            id @ ("exactly_one" | "at_least_one" | "at_most_one") => {
                let some = |p: &&Value| {
                    let v = field(v, p);
                    !v.is_null() && v != "" && v != json!([])
                };
                let n = names.unwrap().iter().filter(some).count();
                id != "at_most_one" && n == 0 || id != "at_least_one" && n > 1
            }
            id => panic!("the second judge does not know {id}"),
        };
        if broken {
            return Some(format!("{} {v}", c.id));
        }
    }
    match &node.shape {
        Shape::List(i) => v
            .as_array()?
            .iter()
            .find_map(|v| forbids(f, *i, v, scopes, false)),
        Shape::Map(i) => v
            .as_object()?
            .values()
            .find_map(|v| forbids(f, *i, v, scopes, false)),
        Shape::OneOf(arms) => {
            let Some(arm) = arms.iter().find(|a| v["mode"] == a.tag) else {
                return Some("no such alternative".into());
            };
            match (arm.of, v.get("value")) {
                (Some(of), Some(v)) if *v == "" && !f.node(of).empty => {
                    Some(format!("content of {} is empty", arm.tag))
                }
                (Some(of), Some(v)) => forbids(f, of, v, scopes, false),
                (None, None) => None,
                _ => Some(format!("content of {}", arm.tag)),
            }
        }
        Shape::Record(asks) => {
            if !group {
                scopes.push(v)
            }
            let mut out = None;
            for a in asks {
                let asked = a.when.as_ref().is_none_or(|c| holds(c, scopes));
                let here = v.get(&a.key).filter(|v| !v.is_null());
                out = match (asked, here) {
                    (false, Some(v)) => Some(format!("{} = {v} does not apply", a.key)),
                    (true, None) if owed(a, scopes) => Some(format!("{} is missing", a.key)),
                    (true, Some(v))
                        if *v == ""
                            && !matches!(a.absent, Absent::Means(_))
                            && owed(a, scopes)
                            && !f.node(a.shape).empty =>
                    {
                        Some(format!("{} is owed and empty", a.key))
                    }
                    (_, Some(v)) => forbids(f, a.shape, v, scopes, f.is_group(a)),
                    _ => None,
                };
                if out.is_some() {
                    break;
                }
            }
            if !group {
                scopes.pop();
            }
            out.or_else(|| {
                v.as_object()?
                    .keys()
                    .find(|k| !node.rest && !asks.iter().any(|a| a.key == **k))
                    .map(|k| format!("{k} is nobody"))
            })
        }
        _ => None,
    }
}
/// Does the form say plainly, for the alternatives that are really chosen, that this is no secret?
fn declared_plain(f: &Form, doc: &Value, path: &str) -> bool {
    let (mut n, mut v) = (0, doc);
    let mut keys = path.split('/').skip(1);
    loop {
        if matches!(f.node(n).shape, Shape::Open) {
            return true;
        }
        if !crate::plan::holds(f, n, &Shape::is_secret) {
            return true;
        }
        let Some(k) = keys.next() else { return false };
        let next = match &f.node(n).shape {
            Shape::List(i) if v.is_array() => Some(*i),
            Shape::Map(i) if v.is_object() => Some(*i),
            Shape::Record(a) => match a.iter().find(|a| a.key == k) {
                Some(a) => Some(a.shape),
                None if f.node(n).rest => return true,
                None => None,
            },
            Shape::OneOf(a) if k == "value" => {
                a.iter().find(|a| v["mode"] == a.tag).and_then(|a| a.of)
            }
            _ => None,
        };
        let Some(next) = next else { return false };
        n = next;
        v = match v {
            Value::Array(a) => &a[k.parse::<usize>().unwrap()],
            v => &v[k],
        }
    }
}
fn texts(v: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match v {
        Value::String(s) if s.contains("hunter") => out.push((path.into(), s.clone())),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, v)| texts(v, &format!("{path}/{i}"), out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(k, v)| texts(v, &format!("{path}/{k}"), out)),
        _ => {}
    }
}
/// What people, scripts and old clients do to a document.
fn spoil(r: &mut Rng, v: &mut Value, secrets: bool) {
    fn all(v: &Value, path: &str, out: &mut Vec<String>) {
        out.push(path.into());
        match v {
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, v)| all(v, &format!("{path}/{i}"), out)),
            Value::Object(o) => o
                .iter()
                .for_each(|(k, v)| all(v, &format!("{path}/{k}"), out)),
            _ => {}
        }
    }
    let mut paths = vec![];
    all(v, "", &mut paths);
    let p = &paths[r.below(paths.len())];
    let kind = r.below(9);
    let Some(t) = v.pointer_mut(p) else { return };
    let hunter = format!("hunter{}", r.below(90) + 10);
    match (kind, &mut *t) {
        (0..=2, Value::Number(n)) if n.is_i64() => *t = json!(n.as_f64()),
        (0..=2, Value::Object(o)) if o.contains_key("mode") => {
            o.insert("mode".into(), json!(["none", "p", "q", "p2"][r.below(4)]));
        }
        (3, Value::String(s)) if s.starts_with("hunter") => {
            *t = [json!([hunter, 5]), json!({"x": hunter}), json!([[hunter]])][r.below(3)].clone()
        }
        (4, Value::Object(o)) => {
            o.insert(["psw", "a", "value", "b"][r.below(4)].into(), json!(hunter));
        }
        (5, t) if secrets => *t = json!(hunter),
        (6, Value::Number(_)) => *t = json!(4.5),
        (7, t) => *t = Value::Null,
        _ => {}
    }
}
#[derive(Default, Debug)]
struct Count {
    forms: usize,
    documents: usize,
    ready: usize,
    refused: usize,
    hidden: usize,
    whole_as_float: usize,
    computed: usize,
}
fn trial(seed: u64, n: &mut Count, vectors: &mut Vec<Value>) -> Result<(), String> {
    let kinds = Kinds::core();
    let mut g = Gen {
        r: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1),
        uid: 0,
    };
    let Ok(form) = build(&g.fields(2, false)).form.freeze(&kinds) else {
        return Ok(());
    };
    let secrets = crate::plan::holds(&form, 0, &Shape::is_secret);
    n.forms += 1;
    for k in 0..10 {
        let mut r = Rng(seed ^ (k + 1) * 104729);
        let doc = Doc {
            form: &form,
            r: &mut r,
            results: BTreeMap::new(),
            n: 0,
        }
        .node(0, "", 0);
        // As a client sends it: secrets are texts, expressions are not of interest here.
        fn raw(t: &Tree) -> Value {
            match t {
                Tree::Sealed(s) => json!(s.reveal().replace("secret", "hunter0")),
                Tree::List(l) => l.iter().map(raw).collect(),
                Tree::Object(o) => {
                    Value::Object(o.iter().map(|(k, t)| (k.clone(), raw(t))).collect())
                }
                t => t.json(),
            }
        }
        let mut doc = raw(&doc);
        for _ in 0..r.below(4) {
            spoil(&mut r, &mut doc, secrets)
        }
        n.documents += 1;
        n.whole_as_float += doc.to_string().contains(".0") as usize;
        let done = check(&form, &kinds, doc.clone().into());
        let fail = |why: String| {
            Err(format!(
                "seed {seed}: {why}\nform {}\ndoc {doc}\n{done:?}",
                form.to_json()
            ))
        };
        // (2)
        let mut said = vec![];
        texts(&doc, "", &mut said);
        let draft = match &done {
            Ok(v) => v.draft(),
            Err(r) => &r.draft,
        };
        let stored = draft
            .clone()
            .stow(vec![], &mut Vault::new())
            .map_err(|e| format!("{e:?}"))?;
        let shown = format!("{done:?} {}", stored.to_json());
        for (p, s) in said.iter().filter(|_| secrets) {
            let elsewhere = said
                .iter()
                .any(|(q, t)| t == s && declared_plain(&form, &doc, q));
            if shown.contains(s.as_str()) && !elsewhere {
                return fail(format!("{p} shows {s}"));
            }
            n.hidden += !elsewhere as usize
        }
        if vectors.len() < 120 && doc.to_string().len() < 160 {
            let r = match &done {
                Ok(v) => &v.report,
                Err(r) => &r.report,
            };
            let one = |f: &Finding| json!({"path": f.path, "code": f.code, "only_if": f.only_if});
            let mut sealed = vec![];
            draft.walk("", &mut |p, t| {
                if matches!(t, Tree::Sealed(_)) {
                    sealed.push(p.to_owned())
                }
            });
            vectors.push(json!({"form": form.to_json(), "id": form.id(), "document": doc, "wrong": r.wrong.iter().map(one).collect::<Vec<_>>(), "aside": r.aside, "sealed": sealed, "filled": r.filled}))
        }
        let Ok(valid) = &done else {
            n.refused += 1;
            continue;
        };
        // (3)
        let again = check(&form, &kinds, valid.draft().tree().clone());
        let Ok(ready) = valid.clone().ready() else {
            return fail("something waits".into());
        };
        match again.map(|v| v.ready()) {
            Ok(Ok(a)) if a.tree() == ready.tree() => {}
            other => return fail(format!("read again: {other:?}")),
        }
        // (1)
        n.ready += 1;
        let clean = plain(ready.tree());
        if let Some(why) = forbids(&form, 0, &clean, &mut vec![], false) {
            return fail(format!("the code gets {clean}: {why}"));
        }
        // (4) What is right with a value is never refused while the value is still computed, and it
        // is the same when the value arrives.
        let mut places = vec![];
        valid.draft().tree().walk("", &mut |p, t| {
            let mut plain = !p.is_empty();
            t.walk("", &mut |_, t| plain &= matches!(t, Tree::Leaf(_) | Tree::List(_) | Tree::Object(_)));
            let at = crate::vault::place(&form, valid.draft().tree(), p).1;
            if plain && at.is_some_and(|at| form.node(at).outside == Outside::Anything) {
                places.push(p.to_owned())
            }
        });
        for _ in 0..3 {
            let (mut open, mut results) = (valid.draft().tree().clone(), BTreeMap::new());
            for _ in 0..1 + r.below(3) {
                let Some(p) = places.get(r.below(places.len())) else { break };
                let Some(t) = open.at_mut(p).filter(|t| t.computed().is_empty()) else { continue };
                let source = From::Expression { text: "$x".into() };
                results.insert(p.clone(), std::mem::replace(t, Tree::From(source.into())).json());
            }
            let Ok(early) = check(&form, &kinds, open.clone()) else {
                return fail(format!("refused too early: {open:?}\n{:?}", check(&form, &kinds, open.clone())));
            };
            n.computed += 1;
            let late = settle(&form, &kinds, &early, &results, &|_, v| Ok(v.into()));
            match late {
                Ok(l) if l.tree() == ready.tree() => {}
                l => return fail(format!("later it is another value: {results:?} {l:?}")),
            }
        }
    }
    Ok(())
}
/// `Changed` over forms that nobody wrote. What its form lets through can only break what stands
/// between fields: never the kind or the limit of one value. What nobody named stays.
#[test]
fn a_change_brings_nothing_that_the_form_forbids() {
    use crate::patch::{lay, read_change};
    let kinds = Kinds::core();
    let (mut right, mut wrong) = (0, 0);
    for seed in 1..12_000u64 {
        let mut g = Gen { r: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1), uid: 0 };
        let model = g.fields(2, false);
        let Some(ty @ Ty::Record(_)) = (crate::agree::Write { old: None }).ty(&G::Rec(model), None) else {
            continue;
        };
        let ty: &'static Ty = Box::leak(Box::new(ty));
        let (form, change) = (lower(*ty, 0, &[]).form, lower(Ty::Changed(ty), 0, &[]));
        if !lint(&form, &kinds).is_empty() {
            continue;
        }
        assert!(change.faults.is_empty() && lint(&change.form, &kinds).is_empty(), "seed {seed}");
        for k in 0..6 {
            let mut r = Rng(seed ^ (k + 1) * 104729);
            let mut one = |form: &Form| {
                let t = Doc { form, r: &mut r, results: BTreeMap::new(), n: 0 }.node(0, "", 0);
                let v = check(form, &kinds, t).ok()?;
                Some(v.ready().ok()?.tree().clone())
            };
            let (Some(old), Some(new)) = (one(&form), one(&change.form)) else {
                continue;
            };
            let (set, clear) = read_change(ty, Some(new)).unwrap();
            let next = lay(&set, &clear, &old);
            match check(&form, &kinds, next) {
                Ok(v) => {
                    right += 1;
                    let ready = v.ready().unwrap();
                    let clean = plain(ready.tree());
                    assert_eq!(forbids(&form, 0, &clean, &mut vec![], false), None, "seed {seed}");
                    let was = plain(&old);
                    for (key, v) in clean.as_object().unwrap() {
                        let at = format!("/{key}");
                        let same = set.contains_key(&at) || clear.contains(&at) || was.get(key).is_none();
                        assert!(same || was[key] == *v, "seed {seed}: {at} was {} is {v}", was[key]);
                    }
                }
                Err(r) => {
                    wrong += 1;
                    let between = ["required", "exactly_one", "at_least_one", "at_most_one", "ordered"];
                    assert!(r.wrong.iter().all(|f| between.contains(&f.code.as_str())), "seed {seed} {:?}", r.lines());
                }
            }
        }
    }
    println!("changes that fit {right}, refused as a whole {wrong}");
    assert!(right > 5000 && wrong > 50);
}
#[test]
fn the_code_never_gets_what_the_form_forbids() {
    let (mut n, mut vectors) = (Count::default(), vec![]);
    for seed in 1..30_000 {
        if let Err(e) = trial(seed, &mut n, &mut vectors) {
            panic!("{e}\n{n:?}")
        }
    }
    println!("{n:?}");
    assert!(n.ready > 50_000 && n.refused > 10_000 && n.hidden > 10_000);
    // The same cases for a client without Rust: form, document, what the server says.
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/check.json");
    let text = serde_json::to_string_pretty(&vectors).unwrap() + "\n";
    if std::env::var("VECTORS").is_ok() {
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors")).unwrap();
        std::fs::write(file, &text).unwrap()
    }
    assert!(
        std::fs::read_to_string(file).unwrap_or_default() == text,
        "the vectors have changed: VECTORS=1 writes them"
    );
}
