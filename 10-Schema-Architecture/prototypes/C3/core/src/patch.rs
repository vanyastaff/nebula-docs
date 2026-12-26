//! One struct, four forms (S15): create = `T`, update = `Changed<T>` (from Worlds), output =
//! `Shown<T>`. Nobody keeps four structs in step.
use crate::table::*;
use crate::take::*;
use crate::tree::Tree;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

/// Per field: keep, set, and clear if the field may be absent. Inside, a field has its address; one
/// of a computed enum is `/pick/y`.
#[derive(Clone, Debug, PartialEq)]
pub struct Changed<T> {
    set: BTreeMap<String, Tree>,
    clear: BTreeSet<String>,
    of: PhantomData<fn() -> T>,
}
impl<T: Ask> Changed<T> {
    pub fn is_nothing(&self) -> bool {
        self.set.is_empty() && self.clear.is_empty()
    }
    /// What an API wants to hear: only the changed fields; a cleared one is `None`.
    pub fn parts(&self) -> impl Iterator<Item = (&str, Option<&Tree>)> {
        let clear = self.clear.iter().map(|k| (k.as_str(), None));
        self.set
            .iter()
            .map(|(k, t)| (k.as_str(), Some(t)))
            .chain(clear)
    }
    /// The change on top of what is stored: a draft, not a value (from B). What is cleared is not
    /// there, so it means what silence means. Only a check says whether the whole is right.
    pub fn onto(&self, stored: &Tree) -> Tree {
        lay(&self.set, &self.clear, stored)
    }
    /// The same for a value in the hand: checked as a whole, with the rules between its fields.
    pub fn over(&self, old: &T, kinds: &crate::Kinds) -> Result<T, crate::Refused> {
        let form = lower(T::TY, 0, &[]).form;
        let valid = crate::check(&form, kinds, self.onto(&old.tree()))?;
        let draft = valid.draft().clone();
        let ready = valid.ready()?;
        T::take(Some(ready.tree().clone())).map_err(|e| {
            let mut report = crate::Report::default();
            report.wrong(&e.at, "wrong_kind", serde_json::json!({"want": e.want}));
            crate::Refused { draft, report }
        })
    }
}
/// The rows of a record, those of `flat` structs among them.
pub(crate) fn for_rows(ty: &Ty, f: &mut dyn FnMut(&'static Row)) {
    match ty {
        Ty::Record(t) => t
            .rows
            .iter()
            .filter(|r| !r.rest)
            .for_each(|r| if r.flat { for_rows(&r.ty, f) } else { f(r) }),
        Ty::Named { over, .. } | Ty::Changed(over) | Ty::Shown(over) => for_rows(over, f),
        _ => {}
    }
}
impl<T: Ask> Ask for Changed<T> {
    const TY: Ty = Ty::Changed(&T::TY);
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        let (set, clear) = read_change(&T::TY, v)?;
        Ok(Changed {
            set,
            clear,
            of: PhantomData,
        })
    }
    fn tree(&self) -> Tree {
        let mut out = Tree::object();
        for (k, t) in &self.set {
            out.put(k, tagged("set", Some(t.clone())));
        }
        for k in &self.clear {
            out.put(k, tagged("clear", None));
        }
        out
    }
}
/// `T` as an output: a secret is only ever written, so it is not in this form at all.
#[derive(Clone, Debug, PartialEq)]
pub struct Shown<T>(pub T);
impl<T: Ask> Ask for Shown<T> {
    const TY: Ty = Ty::Shown(&T::TY);
    const ABSENT: Absence = T::ABSENT;
    fn take(_: Option<Tree>) -> Result<Self, Broken> {
        Err(Broken::new("an output, which is only given"))
    }
    fn tree(&self) -> Tree {
        fn clean(t: Tree) -> Option<Tree> {
            match t {
                Tree::Sealed(_) => None,
                Tree::List(l) => Some(Tree::List(l.into_iter().filter_map(clean).collect())),
                Tree::Object(o) => Some(Tree::Object(
                    o.into_iter()
                        .filter(|(_, t)| !t.is_null())
                        .filter_map(|(k, t)| Some((k, clean(t)?)))
                        .collect(),
                )),
                t => Some(t),
            }
        }
        clean(self.0.tree()).unwrap_or(Tree::Leaf(Value::Null))
    }
}

type Parts = (BTreeMap<String, Tree>, BTreeSet<String>);
pub(crate) fn read_change(ty: &Ty, v: Option<Tree>) -> Result<Parts, Broken> {
        let (mut set, mut clear) = (BTreeMap::new(), BTreeSet::new());
        let mut all = vec![];
        let mut groups = BTreeSet::new();
        for_rows(ty, &mut |r| {
            if matches!(r.ty, Ty::Cases(_)) {
                groups.insert(r.key);
            }
        });
        for (k, t) in record(v)? {
            let at = format!("/{}", crate::esc(&k));
            if groups.contains(k.as_str()) {
                let inner = record(Some(t))?.into_iter();
                all.extend(inner.map(|(k, t)| (format!("{at}/{}", crate::esc(&k)), t)))
            } else {
                all.push((at, t))
            }
        }
        for (at, t) in all {
            match variant(Some(t))? {
                (m, Some(t)) if m == "set" => drop(set.insert(at, t)),
                (m, _) if m == "clear" => drop(clear.insert(at)),
                _ => {}
            }
        }
        Ok((set, clear))
}
pub(crate) fn lay(set: &BTreeMap<String, Tree>, clear: &BTreeSet<String>, stored: &Tree) -> Tree {
    let mut t = stored.clone();
    if t.is_null() {
        t = Tree::object()
    }
    for k in clear {
        t.cut(k);
    }
    for (k, v) in set {
        t.put(k, v.clone());
    }
    t
}
