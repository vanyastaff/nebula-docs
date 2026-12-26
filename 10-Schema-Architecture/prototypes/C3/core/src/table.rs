//! What a Rust type says about itself: one const table. From it come the form, the look and the
//! moves from the last released edition. `audit` compares the table with that edition in rustc.
use crate::form::*;
use crate::kinds::{Fault, Kinds, Witness};
use crate::check::{Reader, Seen, decide};
use crate::patch::for_rows;
use crate::{Broken, Tree};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// A type that can stand in a form.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be asked in a form",
    note = "derive `Form` for it, or implement `Ask` over a known shape"
)]
pub trait Ask: Sized {
    const TY: Ty;
    const ABSENT: Absence;
    fn take(v: Option<Tree>) -> Result<Self, Broken>;
    /// The answer as a document; a secret in it stays sealed.
    fn tree(&self) -> Tree;
    /// The same as JSON. A secret and a component are `null` there.
    fn give(&self) -> Value {
        self.tree().json()
    }
}
/// The input of a component: a type with a name and a past.
pub trait Rooted: Ask {
    const ID: &'static str;
    fn edition() -> &'static Edition;
    /// The released editions, oldest first.
    fn chain() -> &'static [Edition];
}
/// Values that a condition may look at.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot decide whether another field is asked")]
pub trait Decides: Ask {
    /// What a condition compares with. An answer that may be left out is compared by what it is when
    /// it is there; when it is not, `==`, `<` and `matches` do not hold.
    type Plain: Ask;
}

#[derive(Clone, Copy)]
pub enum Ty {
    Text,
    Int(i128, i128),
    Number,
    Bool,
    Open,
    Secret,
    Cells,
    Use(&'static str),
    Choice(&'static [Opt]),
    List(&'static Ty),
    Map(&'static Ty),
    Record(&'static Table),
    Union(&'static Arms),
    /// Alternatives that other answers pick (from Computed arms). In the form they are fields with
    /// conditions; only the Rust type is an enum.
    Cases(&'static Arms),
    /// The update form of a record, and the form of it as an output (`patch.rs`).
    Changed(&'static Ty),
    Shown(&'static Ty),
    /// A stranger's (or the core's) name over a known shape; `args` is JSON.
    Named {
        id: &'static str,
        rev: u32,
        args: &'static str,
        over: &'static Ty,
    },
    /// A type on its way back to itself.
    Later(fn() -> Ty),
}
pub struct Table {
    pub name: &'static str,
    pub rows: &'static [Row],
    pub rules: &'static [Limit],
    pub within: &'static [(&'static str, C)],
    pub dropped: &'static [&'static str],
    /// Loaders for fields of nested structs: (field, loader).
    pub loads: &'static [(&'static str, Loads)],
}
/// A loader by name and the fields of the same struct that it needs.
#[derive(Clone, Copy)]
pub struct Loads {
    pub id: &'static str,
    pub needs: &'static [&'static str],
}
pub struct Arms {
    pub name: &'static str,
    pub arms: &'static [ArmRow],
}
pub struct ArmRow {
    pub key: &'static str,
    pub was: &'static str,
    pub of: Option<Ty>,
    pub face: Face,
}
pub struct Opt {
    pub key: &'static str,
    pub was: &'static str,
    pub label: &'static str,
}
pub struct Row {
    pub rust: &'static str,
    pub key: &'static str,
    pub ty: Ty,
    pub absent: Absence,
    pub limits: &'static [Limit],
    /// What each row of a list, or each value of a dictionary, must keep.
    pub each: &'static [Limit],
    pub when: Option<C>,
    /// `must(..)`: an answer is owed while this holds.
    pub must_when: Option<C>,
    pub outside: Outside,
    /// `""` is an answer here, although one is owed.
    pub empty: bool,
    pub was: &'static str,
    pub table: &'static [(fn() -> Value, fn() -> Value)],
    pub follow: bool,
    /// The author knows that stored values will be refused, and says why.
    pub breaks: &'static str,
    /// The fields of this struct stand beside mine, without a level of their own.
    pub flat: bool,
    /// Takes every key that nobody names (T14).
    pub rest: bool,
    /// Which alternative of a `Ty::Cases` is asked when; the first that holds; `None` = otherwise.
    pub cases: &'static [(&'static str, Option<C>)],
    pub face: Face,
}
#[derive(Clone, Copy)]
pub enum Absence {
    Must,
    Nothing,
    Means(Lit, fn() -> Value),
}
/// What rustc can compare of a default.
#[derive(Clone, Copy)]
pub enum Lit {
    Int(i128),
    Bool(bool),
    Text(&'static str),
    Key(&'static str),
    Empty,
    Other,
}
#[derive(Clone, Copy)]
pub enum Num {
    Int(i128),
    Real(f64),
    Open,
}
#[derive(Clone, Copy)]
pub struct Limit {
    pub id: &'static str,
    pub args: Args,
}
#[derive(Clone, Copy)]
pub enum Args {
    MinMax(Num, Num),
    /// Two decimals.
    Between(&'static str, &'static str),
    File(&'static [&'static str], u64),
    Re(&'static str),
    /// Names of Rust fields; the form gets their addresses.
    Fields(&'static [&'static str]),
    Json(&'static str),
}
pub enum C {
    Is(&'static str, fn() -> Value),
    Tag(&'static str, &'static str),
    Order(&'static str, Than, fn() -> Value),
    Matches(&'static str, &'static str),
    Given(&'static str),
    Not(&'static C),
    All(&'static [C]),
    Any(&'static [C]),
}
pub struct Face {
    pub label: &'static str,
    pub help: &'static str,
    pub example: &'static str,
    pub group: &'static str,
    pub look: &'static str,
    /// What the editor writes into a new form. Never a meaning.
    pub start: Option<fn() -> Value>,
    pub loads: Option<Loads>,
}
/// Used by the derive: the handle proves the field, the value must have its type.
pub fn give_like<S, T: Decides>(_: fn(&S) -> &T, v: T::Plain) -> Value {
    v.give()
}
pub fn optional<S, T>(_: fn(&S) -> &Option<T>) {}
pub fn decides<S, T: Decides>(_: fn(&S) -> &T) {}
pub fn field<S, T>(_: fn(&S) -> &T) {}
pub fn in_order<S, T: crate::HasOrder>(_: fn(&S) -> &T) {}

// ---------- the look, a second document for a form ----------
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub order: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub help: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub example: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// `acme.cron_editor|text`: an unknown one falls back to what follows, then to the shape.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub look: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub start: Value,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loads: Option<Loading>,
}
/// Who offers answers here, and the addresses of the answers that he needs for it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Loading {
    pub id: String,
    pub needs: Vec<String>,
}
pub type Look = BTreeMap<String, Entry>;

// ---------- the moves from one edition to the next ----------
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Moves {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub takes: Vec<Take>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TagMove>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drops: Vec<String>,
    /// Only on the way back: places that were dropped; a newcomer under the same key is not them.
    #[serde(skip)]
    pub apart: Vec<String>,
    /// Address in the new form -> what its author says about refused old values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub breaks: BTreeMap<String, String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Take {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table: Vec<(Value, Value)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow: bool,
}
/// Another spelling of an alternative or an option.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TagMove {
    pub at: String,
    pub old_at: String,
    pub from: String,
    pub to: String,
}
#[derive(Clone, Debug)]
pub struct Edition {
    pub form: Form,
    pub look: Look,
    pub moves: Moves,
    /// What rustc could not see. `admit` adds what depends on the kinds of the installation.
    pub faults: Vec<Fault>,
    /// What strangers' checks said about their samples when this edition was sealed.
    pub words: Vec<Witness>,
}
impl Moves {
    /// Nothing moves.
    pub fn is_still(&self) -> bool {
        self.takes.is_empty() && self.tags.is_empty() && self.drops.is_empty()
    }
}
impl Edition {
    pub fn admit(&self, kinds: &Kinds) -> Vec<Fault> {
        self.faults
            .iter()
            .cloned()
            .chain(crate::lint::lint(&self.form, kinds))
            .collect()
    }
}

/// Table -> edition. `past` are the released editions; a move that one of them has is spent.
pub fn lower(ty: Ty, era: u32, past: &[Edition]) -> Edition {
    let mut l = Lower {
        nodes: vec![],
        look: Look::new(),
        moves: Moves::default(),
        stack: vec![],
        later: false,
        shown: false,
        last: past.last().map(|e| tags(&e.form)).unwrap_or_default(),
        past,
        lost: vec![],
    };
    l.ty(&ty, "", "");
    let form = Form {
        nodes: l.nodes,
        era,
    }
    .sorted()
    .unwrap_or_else(|e| {
        l.lost.push(Fault::new("form", json!(e)));
        Form {
            nodes: vec![Node::new(Shape::Record(vec![]))],
            era,
        }
    });
    // Two fields of one shape that change names, or a dropped field that comes back with another
    // meaning, leave no trace in the content. The author gives the form an era then.
    let id = form.id();
    let known = past.iter().rposition(|e| e.form.id() == id);
    if known.is_some_and(|i| i + 1 < past.len() || !l.moves.is_still()) {
        l.lost.push(Fault::new(
            "an_old_name_for_a_new_meaning",
            json!({"form": id, "say": "era"}),
        ))
    }
    Edition {
        form,
        look: l.look,
        moves: l.moves,
        faults: l.lost,
        words: vec![],
    }
}
struct Lower<'a> {
    nodes: Vec<Node>,
    look: Look,
    moves: Moves,
    stack: Vec<(&'static str, At)>,
    later: bool,
    /// Secrets are left out.
    shown: bool,
    past: &'a [Edition],
    /// The addresses of the last edition. A `was` in a type that is used at a new place too speaks
    /// only about the old one.
    last: BTreeMap<String, BTreeSet<String>>,
    lost: Vec<Fault>,
}
/// Address -> its options or alternatives.
fn tags(f: &Form) -> BTreeMap<String, BTreeSet<String>> {
    let of = |at: At| match &f.node(at).shape {
        Shape::Choice(c) => c.iter().cloned().collect(),
        Shape::OneOf(a) => a.iter().map(|a| a.tag.clone()).collect(),
        _ => BTreeSet::new(),
    };
    f.addresses()
        .into_iter()
        .map(|(p, at)| (p, of(at)))
        .collect()
}
fn num(n: Num) -> Value {
    match n {
        Num::Int(i) => i64::try_from(i)
            .map(|i| json!(i))
            .unwrap_or_else(|_| json!(i as u64)),
        Num::Real(f) => json!(f),
        Num::Open => Value::Null,
    }
}
impl Lower<'_> {
    fn ty(&mut self, ty: &Ty, now: &str, old: &str) -> At {
        let known = match ty {
            Ty::Record(t) => Some(t.name),
            Ty::Union(a) | Ty::Cases(a) => Some(a.name),
            Ty::Later(f) => {
                let before = std::mem::replace(&mut self.later, true);
                let at = self.ty(&f(), now, old);
                self.later = before;
                return at;
            }
            Ty::Shown(over) => {
                let before = std::mem::replace(&mut self.shown, true);
                let at = self.ty(over, now, old);
                self.shown = before;
                return at;
            }
            Ty::Changed(over) => return self.changed(over, now, old),
            Ty::Named {
                id,
                rev,
                args,
                over,
            } => {
                let at = self.ty(over, now, old);
                let args = serde_json::from_str(args).unwrap_or(Value::Null);
                self.nodes[at].checks.push(Check {
                    id: (*id).into(),
                    rev: *rev,
                    args,
                });
                return at;
            }
            _ => None,
        };
        // Only a type that was announced as `later` may be on its way back to itself.
        if let Some((_, at)) = self.stack.iter().rfind(|(n, _)| Some(*n) == known)
            && self.later
        {
            return *at;
        }
        let at = self.nodes.len();
        self.nodes.push(Node::new(Shape::Open));
        if let Some(name) = known {
            self.stack.push((name, at))
        }
        let shape = match ty {
            Ty::Text => Shape::Text,
            Ty::Number => Shape::Number,
            Ty::Bool => Shape::Bool,
            Ty::Open => Shape::Open,
            Ty::Secret => Shape::Secret,
            Ty::Cells => Shape::Cells,
            Ty::Use(of) => Shape::Use((*of).into()),
            Ty::Int(min, max) => {
                let args = json!({"min": num(Num::Int(*min)), "max": num(Num::Int(*max))});
                self.nodes[at].checks.push(Check::new("range", args));
                Shape::Int
            }
            Ty::Choice(opts) => {
                for o in opts.iter().filter(|o| !o.was.is_empty()) {
                    self.tag(now, old, o.was, o.key)
                }
                let e = self.look.entry(now.into()).or_default();
                e.options = opts
                    .iter()
                    .map(|o| (o.key.into(), o.label.into()))
                    .collect();
                Shape::Choice(opts.iter().map(|o| o.key.into()).collect())
            }
            Ty::List(i) => Shape::List(self.ty(i, &format!("{now}/*"), &format!("{old}/*"))),
            Ty::Map(i) => Shape::Map(self.ty(i, &format!("{now}/*"), &format!("{old}/*"))),
            Ty::Union(a) => {
                let mut arms = vec![];
                for arm in a.arms {
                    if !arm.was.is_empty() {
                        self.tag(now, old, arm.was, arm.key)
                    }
                    let was = if arm.was.is_empty() { arm.key } else { arm.was };
                    let (n, o) = (format!("{now}/{}", arm.key), format!("{old}/{was}"));
                    self.face(&n, &arm.face, &|_| vec![]);
                    let of = arm.of.as_ref().map(|t| self.ty(t, &n, &o));
                    arms.push(Arm {
                        tag: arm.key.into(),
                        of,
                    })
                }
                Shape::OneOf(arms)
            }
            Ty::Record(t) => {
                self.record(t, at, at, "", now, old, old);
                return self.close(known, at);
            }
            Ty::Cases(_) => {
                // Without a neighbour that picks, there is nothing to pick by.
                self.lost
                    .push(Fault::new("cases_need_a_field", json!({"at": now})));
                Shape::Record(vec![])
            }
            Ty::Named { .. } | Ty::Later(_) | Ty::Changed(_) | Ty::Shown(_) => return at,
        };
        self.nodes[at] = Node {
            checks: std::mem::take(&mut self.nodes[at].checks),
            ..Node::new(shape)
        };
        self.close(known, at)
    }
    /// Every field of a record as `keep | clear | set`; `clear` only if it may be absent. Rules and
    /// conditions belong to the whole thing, not to the change of it.
    fn changed(&mut self, over: &Ty, now: &str, old: &str) -> At {
        let at = self.nodes.len();
        self.nodes.push(Node::new(Shape::Open));
        let mut rows = vec![];
        for_rows(over, &mut |r| rows.push(r));
        let mut asks = vec![];
        for r in rows {
            let (n, o) = (format!("{now}/{}", r.key), format!("{old}/{}", r.key));
            self.face(&n, &r.face, &|_| vec![]);
            if let Ty::Cases(arms) = r.ty {
                // The fields of all alternatives, each as a change; `over` finds the alternative.
                let mut all: Vec<Slot> = vec![];
                for of in arms.arms.iter().filter_map(|a| a.of.as_ref()) {
                    let part = self.changed(of, &n, &o);
                    if let Shape::Record(more) = &self.nodes[part].shape {
                        for s in more {
                            if !all.iter().any(|a| a.key == s.key) {
                                all.push(s.clone())
                            }
                        }
                    }
                }
                let shape = self.nodes.len();
                self.nodes.push(Node::new(Shape::Record(all)));
                asks.push(Slot {
                    key: r.key.into(),
                    shape,
                    absent: Absent::Must,
                    when: None,
                });
                continue;
            }
            let set = self.ty(&r.ty, &format!("{n}/set"), &format!("{o}/set"));
            self.own_words(set, r);
            let mut arms = vec![
                Arm {
                    tag: "keep".into(),
                    of: None,
                },
                Arm {
                    tag: "set".into(),
                    of: Some(set),
                },
            ];
            if !matches!(r.absent, Absence::Must) || r.when.is_some() {
                arms.push(Arm {
                    tag: "clear".into(),
                    of: None,
                })
            }
            let shape = self.nodes.len();
            self.nodes.push(Node::new(Shape::OneOf(arms)));
            asks.push(Slot {
                key: r.key.into(),
                shape,
                absent: Absent::Means(json!({"mode": "keep"})),
                when: None,
            })
        }
        self.nodes[at].shape = Shape::Record(asks);
        at
    }
    fn close(&mut self, known: Option<&str>, at: At) -> At {
        if known.is_some() {
            self.stack.pop();
        }
        at
    }
    fn tag(&mut self, now: &str, old: &str, from: &str, to: &str) {
        let m = TagMove {
            at: now.into(),
            old_at: old.into(),
            from: from.into(),
            to: to.into(),
        };
        let spent = |e: &Edition| {
            e.moves
                .tags
                .iter()
                .any(|t| (&t.at, &t.from, &t.to) == (&m.at, &m.from, &m.to))
        };
        if self.last.get(old).is_some_and(|t| t.contains(from)) && !self.past.iter().any(spent) && !self.moves.tags.contains(&m) {
            self.moves.tags.push(m)
        }
    }
    fn loads(&mut self, now: &str, l: &Loads, needs: Vec<String>) {
        self.look.entry(now.into()).or_default().loads = Some(Loading {
            id: l.id.into(),
            needs,
        });
        if crate::loads::hang_on(&self.look, now).contains(now) {
            self.lost
                .push(Fault::new("loads_in_a_circle", json!({"at": now})))
        }
    }
    fn face(&mut self, now: &str, f: &Face, needs: &dyn Fn(&Loads) -> Vec<String>) {
        let order = self.look.len();
        let e = self.look.entry(now.into()).or_default();
        e.order = order;
        e.label = f.label.into();
        e.help = f.help.into();
        e.example = f.example.into();
        e.group = f.group.into();
        e.look = f.look.into();
        e.start = f.start.map(|f| f()).unwrap_or_default();
        if let Some(l) = &f.loads {
            self.loads(now, l, needs(l))
        }
    }
    /// `scope` is the node that holds rules; `pre` is the way from it to this record.
    fn record(
        &mut self,
        t: &Table,
        at: At,
        scope: At,
        pre: &str,
        now: &str,
        old: &str,
        old_scope: &str,
    ) {
        let mut asks = vec![];
        for r in t.rows {
            if self.shown && matches!(r.ty, Ty::Secret) {
                continue;
            }
            if r.rest {
                self.nodes[at].rest = true;
                continue;
            }
            if let (true, Ty::Record(inner)) = (r.flat, r.ty) {
                // Its fields are mine: the same addresses, the same scope for rules and names.
                self.record(inner, at, scope, pre, now, old, old_scope);
                if let Shape::Record(more) = &mut self.nodes[at].shape {
                    asks.append(more)
                }
                continue;
            }
            let n = format!("{now}/{}", r.key);
            let mut o = format!("{old}/{}", r.key);
            if !r.was.is_empty() {
                let from = format!("{old_scope}{}", r.was);
                let table = r.table.iter().map(|(a, b)| (a(), b())).collect();
                let take = Take {
                    from: from.clone(),
                    to: n.clone(),
                    table,
                    follow: r.follow,
                };
                let spent = |e: &Edition| {
                    e.moves
                        .takes
                        .iter()
                        .any(|t| (&t.from, &t.to) == (&take.from, &take.to))
                };
                if !self.past.iter().any(spent)
                    && (self.past.is_empty() || self.last.contains_key(old_scope))
                {
                    if !self.moves.takes.contains(&take) {
                        self.moves.takes.push(take)
                    }
                    o = from
                }
            } else if r.follow && self.last.contains_key(&o) {
                let take = Take {
                    from: o.clone(),
                    to: n.clone(),
                    table: vec![],
                    follow: true,
                };
                self.moves.takes.push(take)
            } else if r.follow && !self.past.is_empty() {
                self.lost
                    .push(Fault::new("follows_nothing", json!({"at": n})))
            }
            if !r.breaks.is_empty() {
                self.moves.breaks.insert(n.clone(), r.breaks.into());
            }
            let needs = |l: &Loads| {
                l.needs
                    .iter()
                    .map(|f| format!("{now}{}", resolve(t, f)))
                    .collect()
            };
            self.face(&n, &r.face, &needs);
            let must = matches!(r.absent, Absence::Must) && r.when.is_none();
            let shape = match r.ty {
                Ty::Cases(arms) => {
                    let at = self.nodes.len();
                    self.nodes.push(Node::new(Shape::Record(vec![])));
                    self.cases(
                        arms,
                        r,
                        t,
                        at,
                        scope,
                        &format!("{pre}/{}", r.key),
                        pre,
                        &n,
                        &o,
                        old_scope,
                    );
                    at
                }
                Ty::Record(inner) if must && !inner.rows.iter().any(|r| r.rest) => {
                    let at = self.nodes.len();
                    self.nodes.push(Node::new(Shape::Record(vec![])));
                    self.record(
                        inner,
                        at,
                        scope,
                        &format!("{pre}/{}", r.key),
                        &n,
                        &o,
                        old_scope,
                    );
                    at
                }
                ref ty => self.ty(ty, &n, &o),
            };
            self.own_words(shape, r);
            let absent = match r.absent {
                _ if let Some(c) = &r.must_when => Absent::MustWhen(cond(c, t, pre, 0)),
                Absence::Must => Absent::Must,
                Absence::Nothing => Absent::Nothing,
                Absence::Means(_, f) => Absent::Means(f()),
            };
            let when = r.when.as_ref().map(|c| cond(c, t, pre, 0));
            asks.push(Slot {
                key: r.key.into(),
                shape,
                absent,
                when,
            })
        }
        for d in t.dropped {
            let d = format!("{old_scope}{d}");
            if !self.past.iter().any(|e| e.moves.drops.contains(&d)) {
                self.moves.drops.push(d)
            }
        }
        for rule in t.rules {
            let Args::Fields(f) = rule.args else { continue };
            let fields: Vec<_> = f
                .iter()
                .map(|f| format!("{pre}{}", resolve(t, f)))
                .collect();
            self.nodes[scope]
                .checks
                .push(Check::new(rule.id, json!({"fields": fields})))
        }
        self.nodes[at].shape = Shape::Record(asks);
        for (target, l) in t.loads {
            let needs = l
                .needs
                .iter()
                .map(|f| format!("{now}{}", resolve(t, f)))
                .collect();
            match deep(t, target) {
                Some(p) => self.loads(&format!("{now}{p}"), l, needs),
                None => self
                    .lost
                    .push(Fault::new("loads", json!({"at": now, "target": target}))),
            }
        }
        for (target, c) in t.within {
            if !self.within(t, at, target, c, pre) {
                self.lost
                    .push(Fault::new("within", json!({"at": now, "target": target})))
            }
        }
    }
    /// Alternatives that a neighbour picks: one group; every field asks with the condition of its
    /// alternative, and that condition holds only if no earlier one does.
    #[allow(clippy::too_many_arguments)]
    fn cases(
        &mut self,
        arms: &Arms,
        r: &Row,
        t: &Table,
        group: At,
        scope: At,
        pre: &str,
        outer: &str,
        now: &str,
        old: &str,
        old_scope: &str,
    ) {
        // Where nobody picks an alternative, nobody asks its fields: a rule that needs one of them
        // could not be fulfilled.
        for a in arms.arms {
            if let Some(Ty::Record(t)) = &a.of
                && t.rules.iter().any(|r| r.id != "ordered" && r.id != "at_most_one")
            {
                let why = json!({"at": now, "alternative": a.key});
                self.lost.push(Fault::new("a_rule_of_one_alternative", why))
            }
        }
        let mut all: Vec<Slot> = vec![];
        let mut before: Vec<Cond> = vec![];
        for (tag, c) in r.cases {
            let own = c.as_ref().map(|c| cond(c, t, outer, 0));
            let mut when: Vec<Cond> = before
                .iter()
                .filter(|b| !own.as_ref().is_some_and(|c| excludes(c, b)))
                .map(|c| Cond::Not(Box::new(c.clone())))
                .collect();
            when.extend(own.clone());
            before.extend(own);
            let Some(arm) = arms.arms.iter().find(|a| a.key == *tag) else {
                continue;
            };
            let Some(Ty::Record(inner)) = &arm.of else {
                continue;
            };
            let part = self.nodes.len();
            self.nodes.push(Node::new(Shape::Record(vec![])));
            self.record(inner, part, scope, pre, now, old, old_scope);
            let Shape::Record(asks) = std::mem::replace(&mut self.nodes[part].shape, Shape::Open)
            else {
                continue;
            };
            for mut a in asks {
                let mut when = when.clone();
                when.extend(a.when.take());
                a.when = match when.len() {
                    1 => when.pop(),
                    _ => Some(Cond::All(when)),
                };
                let Some(i) = all.iter().position(|b| b.key == a.key) else {
                    all.push(a);
                    continue;
                };
                // The same question in two alternatives is one place, asked in both.
                let one = self.alike(all[i].shape, a.shape, &mut vec![]);
                match one.then(|| either(&all[i], &a)).flatten() {
                    Some(slot) => all[i] = slot,
                    None => self.lost.push(Fault::new(
                        "one_key_two_questions",
                        json!({"at": format!("{now}/{}", a.key)}),
                    )),
                }
            }
        }
        self.nodes[group].shape = Shape::Record(all)
    }
    fn alike(&self, a: At, b: At, seen: &mut Vec<(At, At)>) -> bool {
        if a == b || seen.contains(&(a, b)) {
            return true;
        }
        seen.push((a, b));
        let (x, y) = (&self.nodes[a], &self.nodes[b]);
        let words = |n: &Node| (n.checks.clone(), n.outside, n.empty, n.rest);
        let here = match (&x.shape, &y.shape) {
            (Shape::Record(p), Shape::Record(q)) => {
                let part = |s: &[Slot]| -> Vec<_> {
                    s.iter()
                        .map(|s| (s.key.clone(), s.absent.clone(), s.when.clone()))
                        .collect()
                };
                part(p) == part(q)
            }
            (Shape::OneOf(p), Shape::OneOf(q)) => p.iter().map(|a| &a.tag).eq(q.iter().map(|a| &a.tag)),
            (Shape::List(_), Shape::List(_)) | (Shape::Map(_), Shape::Map(_)) => true,
            (p, q) => p.kids().is_empty() && p == q,
        };
        let (p, q) = (x.shape.kids(), y.shape.kids());
        here && words(x) == words(y)
            && p.len() == q.len()
            && p.iter().zip(&q).all(|(a, b)| self.alike(*a, *b, seen))
    }
    /// Everything that a field says about its own value.
    fn own_words(&mut self, at: At, r: &Row) {
        for l in r.limits {
            self.limit(at, l, &r.ty)
        }
        for l in r.each {
            match self.content(at, &r.ty) {
                (list, Ty::List(ty) | Ty::Map(ty)) if let Some(i) = self.nodes[list].shape.kids().first() => {
                    self.limit(*i, l, ty)
                }
                _ => self.lost.push(Fault::new("each_needs_rows", json!({"field": r.rust}))),
            }
        }
        self.nodes[at].outside = self.nodes[at].outside.max(r.outside);
        let inner = self.content(at, &r.ty).0;
        self.nodes[inner].empty |= r.empty
    }
    /// What `set` of a `Patch` holds; everything else holds itself.
    fn content<'t>(&self, at: At, ty: &'t Ty) -> (At, &'t Ty) {
        if let (Ty::Union(a), Shape::OneOf(arms)) = (ty, &self.nodes[at].shape)
            && a.name == PATCH
            && let Some(ty) = a.arms.iter().find_map(|a| a.of.as_ref())
            && let Some(at) = arms.iter().find_map(|a| a.of)
        {
            return self.content(at, ty);
        }
        (at, ty)
    }
    fn within(&mut self, t: &Table, at: At, target: &str, c: &C, pre: &str) -> bool {
        let (mut rec, mut ty, mut up) = (at, Some(t), 0);
        let segs: Vec<_> = target.split('.').collect();
        for (i, seg) in segs.iter().enumerate() {
            let Some(row) = ty.and_then(|t| t.rows.iter().find(|r| r.rust == *seg)) else {
                return false;
            };
            let Shape::Record(asks) = &mut self.nodes[rec].shape else {
                return false;
            };
            let Some(ask) = asks.iter_mut().find(|a| a.key == row.key) else {
                return false;
            };
            if i + 1 == segs.len() {
                let new = cond(c, t, pre, up);
                ask.when = Some(match ask.when.take() {
                    Some(own) => Cond::All(vec![own, new]),
                    None => new,
                });
                return true;
            }
            let (mut next, absent) = (ask.shape, ask.absent.clone());
            let mut inner = &row.ty;
            if let (Shape::List(i), Ty::List(ty)) = (&self.nodes[next].shape, inner) {
                (next, inner) = (*i, ty);
                up += 1
            } else if absent != Absent::Must {
                up += 1
            }
            rec = next;
            ty = if let Ty::Record(t) = inner {
                Some(*t)
            } else {
                None
            }
        }
        false
    }
    fn limit(&mut self, at: At, l: &Limit, ty: &Ty) {
        let (at, ty) = self.content(at, ty);
        if matches!(ty, Ty::Later(_)) || self.stack.iter().any(|(_, on)| *on == at) {
            // A type that comes back to itself is one node for all its places.
            return self.lost.push(Fault::new("a_limit_on_itself", json!({"check": l.id})));
        }
        let args = match l.args {
            Args::MinMax(a, b) => {
                let mut o = json!({});
                for (k, v) in [("min", num(a)), ("max", num(b))] {
                    if !v.is_null() {
                        o[k] = v
                    }
                }
                o
            }
            Args::Between(..) | Args::File(..) => Value::Null,
            Args::Re(re) => json!({"re": re}),
            Args::Json(j) => serde_json::from_str(j).unwrap_or(Value::Null),
            Args::Fields(f) => match ty {
                Ty::List(Ty::Record(t)) => {
                    json!({"fields": f.iter().map(|f| resolve(t, f)).collect::<Vec<_>>()})
                }
                _ => Value::Null,
            },
        };
        let args = match l.args {
            Args::Between(a, b) => json!({"min": a, "max": b}),
            Args::File(accept, max) => json!({"accept": accept, "max": max}),
            _ => args,
        };
        let checks = &mut self.nodes[at].checks;
        match checks.iter_mut().find(|c| c.id == l.id && l.id == "range") {
            // The bounds of the Rust type and the limit are one range.
            Some(c) => args
                .as_object()
                .into_iter()
                .flatten()
                .for_each(|(k, v)| c.args[k] = v.clone()),
            None => match checks.iter_mut().find(|c| c.id == "file" && l.id == "file") {
                Some(c) => c.args = args,
                None => checks.push(Check::new(l.id, args)),
            },
        }
    }
}
/// The address of a path of fields. A `flat` struct has no level of its own.
fn resolve(t: &Table, path: &str) -> String {
    let mut rows: Option<&[Row]> = Some(t.rows);
    let mut out = String::new();
    for seg in path.split('.') {
        let row = rows.and_then(|r| r.iter().find(|r| r.rust == seg));
        if !row.is_some_and(|r| r.flat) {
            out += "/";
            out += row.map_or(seg, |r| r.key);
        }
        rows = row.and_then(|r| {
            if let Ty::Record(t) = r.ty {
                Some(t.rows)
            } else {
                None
            }
        });
    }
    out
}
/// The same through lists: `rows.column` is `/rows/*/column`.
fn deep(t: &Table, path: &str) -> Option<String> {
    let mut rows: Option<&[Row]> = Some(t.rows);
    let mut out = String::new();
    for seg in path.split('.') {
        let row = rows?.iter().find(|r| r.rust == seg)?;
        if !row.flat {
            out = format!("{out}/{}", row.key)
        }
        let (ty, star) = match row.ty {
            Ty::List(i) | Ty::Map(i) => (*i, true),
            ty => (ty, false),
        };
        rows = if let Ty::Record(t) = ty {
            Some(t.rows)
        } else {
            None
        };
        if star && rows.is_some() {
            out += "/*"
        }
    }
    Some(out)
}
pub(crate) fn cond(c: &C, t: &Table, pre: &str, up: usize) -> Cond {
    let read = |p: &str| Read {
        up,
        path: format!("{pre}{}", resolve(t, p)),
    };
    let all = |cs: &[C]| cs.iter().map(|c| cond(c, t, pre, up)).collect();
    match c {
        C::Is(p, v) => Cond::Is(read(p), vec![v()]),
        C::Tag(p, tag) => Cond::Is(read(p), vec![json!(tag)]),
        C::Order(p, than, v) => Cond::Order(read(p), *than, v()),
        C::Matches(p, re) => Cond::Matches(read(p), (*re).into()),
        C::Given(p) => Cond::Given(read(p)),
        C::Not(c) => Cond::Not(Box::new(cond(c, t, pre, up))),
        C::All(cs) => Cond::All(all(cs)),
        C::Any(cs) => Cond::Any(all(cs)),
    }
}

pub(crate) const PATCH: &str = "patch";
/// Both ask one answer for a value, and never the same value.
fn excludes(a: &Cond, b: &Cond) -> bool {
    matches!((a, b), (Cond::Is(x, v), Cond::Is(y, w)) if x == y && v.iter().all(|v| !w.contains(v)))
}
fn any(a: Cond, b: Cond) -> Cond {
    match (a, b) {
        (a, b) if a == b => a,
        (Cond::Is(x, mut v), Cond::Is(y, w)) if x == y => {
            v.extend(w);
            Cond::Is(x, v)
        }
        (Cond::Any(mut v), b) => {
            v.push(b);
            Cond::Any(v)
        }
        (a, b) => Cond::Any(vec![a, b]),
    }
}
/// One place that is asked for `a` and for `b`. `None`: silence means one thing here, another there.
fn either(a: &Slot, b: &Slot) -> Option<Slot> {
    let when = match (&a.when, &b.when) {
        (Some(a), Some(b)) => Some(any(a.clone(), b.clone())),
        _ => None,
    };
    let owed = |s: &Slot| match (&s.absent, &s.when) {
        (Absent::Must, Some(w)) => Some(Some(w.clone())),
        (Absent::MustWhen(c), Some(w)) => Some(Some(Cond::All(vec![w.clone(), c.clone()]))),
        (Absent::Nothing, _) => Some(None),
        _ => None,
    };
    let absent = if a.absent == b.absent && !matches!(a.absent, Absent::MustWhen(_)) {
        a.absent.clone()
    } else {
        match (owed(a)?, owed(b)?) {
            (Some(a), Some(b)) => Absent::MustWhen(any(a, b)),
            (Some(c), None) | (None, Some(c)) => Absent::MustWhen(c),
            (None, None) => Absent::Nothing,
        }
    };
    Some(Slot {
        absent,
        when,
        ..a.clone()
    })
}
/// The table of a struct, or of one alternative.
#[doc(hidden)]
pub fn table_of(ty: Ty, alternative: &str) -> Option<&'static Table> {
    match ty {
        Ty::Record(t) => Some(t),
        Ty::Union(a) | Ty::Cases(a) => {
            match a.arms.iter().find(|a| a.key == alternative)?.of {
                Some(Ty::Record(t)) => Some(t),
                _ => None,
            }
        }
        _ => None,
    }
}
/// Which alternative of a computed enum the other answers pick: its cases are asked once more, so
/// the check and the code cannot disagree.
#[doc(hidden)]
pub fn which(
    t: Option<&'static Table>,
    rust: &str,
    o: &BTreeMap<String, Tree>,
) -> Result<&'static str, Broken> {
    let broken = || Broken::new("an alternative");
    let t = t.ok_or_else(broken)?;
    let row = t.rows.iter().find(|r| r.rust == rust).ok_or_else(broken)?;
    for (tag, c) in row.cases {
        match c.as_ref().map(|c| decide(&cond(c, t, "", 0), &Clean(o))) {
            None | Some(Some(true)) => return Ok(tag),
            Some(Some(false)) => {}
            Some(None) => break,
        }
    }
    Err(broken())
}
/// Reads the answers as the code gets them.
struct Clean<'a>(&'a BTreeMap<String, Tree>);
impl Reader for Clean<'_> {
    fn read(&self, r: &Read) -> Seen {
        let mut keys = r.path.split('/').skip(1).map(crate::unesc);
        let first = keys.next().and_then(|k| self.0.get(&k));
        let at = keys.fold(first, |t, k| match t {
            Some(Tree::Object(o)) => o.get(&k),
            _ => None,
        });
        match at {
            None => Seen::Absent,
            Some(t) if t.is_null() => Seen::Absent,
            Some(Tree::Leaf(v)) => Seen::Is(v.clone()),
            Some(Tree::Object(o)) => match o.get("mode") {
                Some(Tree::Leaf(tag)) => Seen::Is(tag.clone()),
                _ => Seen::There,
            },
            Some(_) => Seen::There,
        }
    }
    fn rank(&self, _: &Read, v: &Value) -> Option<crate::Rank> {
        static CORE: std::sync::OnceLock<Kinds> = std::sync::OnceLock::new();
        let core = CORE.get_or_init(Kinds::core);
        crate::kinds::number(v).or_else(|| {
            ["duration", "date", "instant", "decimal"]
                .iter()
                .find_map(|k| core.get(k)?.rank(v))
        })
    }
}
