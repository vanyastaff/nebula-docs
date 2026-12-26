//! Two judges, one question: `audit` (rustc, in the author's crate) and `plan` (the server). Random
//! releases are written as the table that the derive would emit; then both judge the same thing.
//! audit says yes => what plan still finds is on the short list that audit leaves to it.
//! audit says no  => plan has a gap too (or `lower` a fault).
use crate::law::*;
use crate::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn keep<T>(t: T) -> &'static T {
    Box::leak(Box::new(t))
}
fn list<T>(t: Vec<T>) -> &'static [T] {
    Box::leak(t.into_boxed_slice())
}
fn word(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}
/// The table holds functions, not values; these are all the values that the generator uses.
fn val(v: &Value) -> Option<fn() -> Value> {
    fn int<const N: i64>() -> Value {
        json!(N)
    }
    macro_rules! ints { ($($n:literal)*) => { [$(int::<$n> as fn() -> Value),*] } }
    macro_rules! texts { ($($n:tt)*) => { [$((|| json!($n)) as fn() -> Value),*] } }
    let mut all =
        ints![-5 -4 -3 -2 -1 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20].to_vec();
    all.extend(texts![false true "" "dflt" "x" "x2" "y" "z" "w" "no" "yes" [] {} {"mode": "off"} {"mode": "on"} {"mode": "none"} {"mode": "none2"}]);
    all.into_iter().find(|f| f() == *v)
}
fn face() -> Face {
    Face {
        label: "",
        help: "",
        example: "",
        group: "",
        look: "",
        start: None,
        loads: None,
    }
}
pub(crate) struct Write<'a> {
    pub(crate) old: Option<&'a Built>,
}
impl Write<'_> {
    /// `None`: this release cannot be written in Rust like that (an outer condition, a move out of a row).
    pub(crate) fn ty(&self, g: &G, old: Option<&str>) -> Option<Ty> {
        Some(match g {
            G::Text => Ty::Text,
            G::Int(a, b) => Ty::Int(*a as i128, *b as i128),
            G::Bool => Ty::Bool,
            G::Open => Ty::Open,
            G::Secret => Ty::Secret,
            G::Up => return None,
            G::Choice(c) => Ty::Choice(list(
                c.iter()
                    .map(|k| Opt {
                        key: word(k),
                        was: if k == "x2" && self.old.is_some() {
                            "x"
                        } else {
                            ""
                        },
                        label: "",
                    })
                    .collect(),
            )),
            G::List(g, None) => {
                Ty::List(keep(self.ty(g, old.map(|o| format!("{o}/*")).as_deref())?))
            }
            G::List(..) => return None,
            G::Map(g) => Ty::Map(keep(self.ty(g, old.map(|o| format!("{o}/*")).as_deref())?)),
            G::Rec(f) => Ty::Record(self.table(f, old, old)?),
            G::One(arms) => {
                let mut out = vec![];
                for (uid, tag, g) in arms {
                    let was = self
                        .old
                        .and_then(|o| o.tags.get(uid))
                        .map(|(_, t)| t.clone());
                    let (was, at) = match (was, old) {
                        (Some(t), Some(o)) => (
                            if t == *tag { String::new() } else { t.clone() },
                            Some(format!("{o}/{t}")),
                        ),
                        _ => (String::new(), None),
                    };
                    let of = match g {
                        Some(g) => Some(self.ty(g, at.as_deref())?),
                        None => None,
                    };
                    out.push(ArmRow {
                        key: word(tag),
                        was: word(&was),
                        of,
                        face: face(),
                    })
                }
                Ty::Union(keep(Arms {
                    name: "",
                    arms: list(out),
                }))
            }
        })
    }
    fn table(
        &self,
        fields: &[F],
        old: Option<&str>,
        scope: Option<&str>,
    ) -> Option<&'static Table> {
        let mut rows = vec![];
        let mut rules = vec![];
        for f in fields {
            if f.rest() {
                return None;
            }
            let from = self
                .old
                .and_then(|o| o.at.get(&f.uid))
                .map(|(p, ..)| p.clone());
            let by_key = old.map(|o| format!("{o}/{}", f.key));
            let was = match (&from, &by_key, scope) {
                (Some(from), Some(by), Some(scope)) if from != by || !f.table.is_empty() => {
                    let rel = from.strip_prefix(scope)?;
                    // Only inside of its row, and not out of an optional record.
                    word(rel)
                }
                (Some(_), None, _) => return None,
                _ => "",
            };
            let group = matches!((&f.g, &f.absent, &f.when), (G::Rec(_), Absent::Must, None));
            let here = from.or(by_key.filter(|_| group));
            let ty = match (&f.g, group) {
                (G::Rec(inner), true) => Ty::Record(self.table(inner, here.as_deref(), scope)?),
                (g, _) => self.ty(g, here.as_deref())?,
            };
            let absent = match &f.absent {
                Absent::Means(v) => Absence::Means(
                    match v {
                        Value::Number(n) => Lit::Int(n.as_i64()? as i128),
                        Value::Array(_) => Lit::Empty,
                        _ => Lit::Other,
                    },
                    val(v)?,
                ),
                Absent::Nothing => Absence::Nothing,
                _ => Absence::Must,
            };
            let near = |u: u32| fields.iter().find(|x| x.uid == u).map(|x| word(&x.key));
            let when = match &f.when {
                Some((u, v)) if v.is_number() => {
                    let than = [Than::Gt, Than::Gte, Than::Lt, Than::Lte][f.uid as usize % 4];
                    Some(C::Order(near(*u)?, than, val(v)?))
                }
                Some((u, v)) => Some(C::Is(near(*u)?, val(v)?)),
                None => None,
            };
            if let Some(low) = f.above {
                rules.push(Limit {
                    id: "ordered",
                    args: Args::Fields(list(vec![near(low)?, word(&f.key)])),
                })
            }
            let table = f
                .table
                .iter()
                .filter(|_| self.old.is_some())
                .map(|(a, b)| Some((val(a)?, val(b)?)))
                .collect::<Option<Vec<_>>>()?;
            rows.push(Row {
                rust: word(&f.key),
                key: word(&f.key),
                ty,
                absent,
                limits: &[],
                when,
                each: &[],
                must_when: None,
                outside: Outside::Anything,
                empty: matches!(f.g, G::Text) && f.uid % 5 == 1,
                was,
                table: list(table),
                follow: f.follow && self.old.is_some(),
                breaks: "",
                flat: false,
                rest: false,
                cases: &[],
                face: face(),
            })
        }
        Some(keep(Table {
            name: "",
            rows: list(rows),
            rules: list(rules),
            within: &[],
            dropped: &[],
            loads: &[],
        }))
    }
}
fn past(form: &Form) -> &'static Past {
    let num = |v: &Value| v.as_f64().map_or(Num::Open, Num::Real);
    let row = |(at, kind, absent, range, options): SealedLine| SealedAt {
        at: word(&at),
        kind,
        absent: match absent {
            "Must" => Was::Must,
            "Nothing" => Was::Nothing,
            _ => Was::Means,
        },
        min: num(&range["min"]),
        max: num(&range["max"]),
        options: list(options.iter().map(|o| word(o)).collect()),
    };
    keep(Past {
        last: list(sealed_lines(form).into_iter().map(row).collect()),
        spent: &[],
    })
}
/// What rustc cannot see and leaves to `plan`, that is to the test that every plugin has.
const LEFT_TO_PLAN: &[&str] = &[
    "cannot_say",
    "empty_is_no_answer",
    "follow_decides",
    "old_default_is_wrong",
    "no_place_for_the_rest",
    "perhaps_there",
];

#[test]
fn audit_and_plan_agree() {
    let kinds = Kinds::core();
    std::panic::set_hook(Box::new(|_| {}));
    let (mut yes, mut no, mut both, mut left) = (0, 0, 0, BTreeMap::<&str, usize>::new());
    let (mut yes_wrong, mut no_wrong) = (
        BTreeMap::<String, (usize, String)>::new(),
        BTreeMap::<String, (usize, String)>::new(),
    );
    for seed in 1..60_000u64 {
        let mut g = Gen {
            r: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1),
            uid: 0,
        };
        let mut model = g.fields(2, false);
        let first = build(&model);
        if first.form.nodes.len() > 60 || first.form.clone().freeze(&kinds).is_err() {
            continue;
        }
        clear(&mut model);
        for _ in 0..1 + g.r.below(2) {
            g.change(&mut model, 2)
        }
        let now = build(&model);
        let Some(Ty::Record(t)) =
            (Write { old: Some(&first) }).ty(&G::Rec(model.clone()), Some(""))
        else {
            continue;
        };
        let mut said = moves(&first, &now, None);
        if g.r.one_in(3) && !said.drops.is_empty() {
            said.drops.pop();
        }
        // Now and then the author forgets every `was`.
        let forget = g.r.one_in(3);
        let t = match forget {
            true => match (Write { old: None }).ty(&G::Rec(model.clone()), None) {
                Some(Ty::Record(t)) => t,
                _ => continue,
            },
            false => t,
        };
        let drops = list(said.drops.iter().map(|d| word(d)).collect());
        let ty = Ty::Record(keep(Table {
            name: "",
            rows: t.rows,
            rules: t.rules,
            within: &[],
            dropped: drops,
            loads: &[],
        }));
        let e = Edition {
            form: first.form.clone(),
            look: Look::new(),
            moves: Moves::default(),
            faults: vec![],
            words: vec![],
        };
        let edition = lower(ty, 0, std::slice::from_ref(&e));
        if !lint(&edition.form, &kinds).is_empty() {
            continue;
        }
        let p = past(&first.form);
        let seen = std::panic::catch_unwind(|| audit::<256>(keep(ty), p, drops));
        let gaps = plan(
            &kinds,
            &first.form,
            &edition.form,
            &edition.moves,
            Goal::Upgrade,
        )
        .gaps;
        let show = |why: &str| {
            format!(
                "seed {seed} {why}\n old {}\n new {}\n moves {}\n gaps {}",
                first.form.to_json(),
                edition.form.to_json(),
                json!(edition.moves),
                json!(gaps)
            )
        };
        match seen {
            Ok(()) => {
                yes += 1;
                for g in gaps.iter().filter(|g| g.harm == Harm::Breaks) {
                    let tight = g.code == "tighter" && g.what["limit"] != "range";
                    let conditional = g.code == "no_answer"
                        && (g.what["conditional"] == true || g.what["was"] == "asked under another condition");
                    // What a table yields is judged by `plan`: rustc cannot run its functions.
                    let tabled = g.code == "option_gone"
                        && edition
                            .moves
                            .takes
                            .iter()
                            .any(|t| t.to == g.at && !t.table.is_empty());
                    if tabled || LEFT_TO_PLAN.contains(&g.code) || tight || conditional {
                        *left.entry(g.code).or_default() += 1;
                    } else {
                        yes_wrong
                            .entry(g.code.into())
                            .or_insert_with(|| (0, show(&g.at)))
                            .0 += 1
                    }
                }
            }
            Err(why) => {
                no += 1;
                both += gaps.iter().any(|g| g.harm == Harm::Breaks) as usize;
                if gaps.is_empty() && edition.faults.is_empty() {
                    let why = why.downcast_ref::<String>().cloned().unwrap_or_default();
                    let key: String = why.split('`').step_by(2).collect();
                    no_wrong.entry(key).or_insert_with(|| (0, show(&why))).0 += 1
                }
            }
        }
    }
    drop(std::panic::take_hook());
    println!("audit yes {yes}, audit no {no} (plan breaks too: {both}), left to plan {left:?}");
    for (k, (n, one)) in yes_wrong.iter().chain(&no_wrong) {
        println!("DISAGREE {n} x {k}\n{one}\n")
    }
    assert!(yes > 5000 && no > 5000);
    assert!(yes_wrong.is_empty() && no_wrong.is_empty());
}
