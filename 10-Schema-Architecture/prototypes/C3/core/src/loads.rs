//! Answers that come from outside: the options of a choice, the shape of a table. They are help for
//! the editor and stand in the look: a stored answer does not become wrong when a list changes.
//! What a loader needs are other answers of the same form, also the chosen connection.
use crate::check::{alone, look_at};
use crate::form::*;
use crate::kinds::Kinds;
use crate::plan::{Gap, Goal, plan};
use crate::table::{Decides, Look, Moves};
use crate::take::{Broken, Component, Use};
use crate::tree::Tree;
use crate::{Ask, vault::place};
use serde_json::Value;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub struct Query {
    pub search: String,
    /// What the last page called `next`.
    pub page: Option<String>,
    /// Not a list: the label of this stored value, please.
    pub label_of: Option<Value>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Offer {
    pub value: Value,
    pub label: String,
}
#[derive(Clone, Debug)]
pub enum Loaded {
    Page {
        offers: Vec<Offer>,
        next: Option<String>,
    },
    /// For a place of the type `Cells`.
    Shape(Form),
}
#[derive(Clone, Debug, PartialEq)]
pub enum LoadFail {
    Down(String),
    NotAllowed,
}
/// What may be needed: answers that may decide, and connections. A secret is neither.
#[diagnostic::on_unimplemented(message = "a loader cannot need a `{Self}`")]
pub trait Need: Ask {}
impl<T: Decides> Need for T {}
impl<T: Component> Need for Use<T> {}
pub trait Needs: Sized {
    fn take(v: Vec<Option<Tree>>) -> Result<Self, Broken>;
}
macro_rules! needs { ($($t:ident)+) => {
    impl<$($t: Need),+> Needs for ($($t,)+) {
        fn take(v: Vec<Option<Tree>>) -> Result<Self, Broken> {
            let mut v = v.into_iter();
            Ok(($($t::take(v.next().flatten())?,)+))
        }
    }
} }
impl Needs for () {
    fn take(_: Vec<Option<Tree>>) -> Result<Self, Broken> {
        Ok(())
    }
}
needs!(A);
needs!(A B);
needs!(A B C);
pub trait Load: Send + Sync + 'static {
    const ID: &'static str;
    type Needs: Needs;
    fn load(&self, needs: Self::Needs, q: &Query, live: &Live) -> Result<Loaded, LoadFail>;
}
/// The open connections that the asking person may use. The server fills it, not the form.
#[derive(Default)]
pub struct Live(BTreeMap<(&'static str, String), Box<dyn Any + Send + Sync>>);
impl Live {
    pub fn with<T: Component>(mut self, id: &str, live: T::Live) -> Live {
        self.0.insert((T::KEY, id.into()), Box::new(live));
        self
    }
    pub fn of<T: Component>(&self, chosen: &Use<T>) -> Result<&T::Live, LoadFail> {
        let live = self
            .0
            .get(&(T::KEY, chosen.id.clone()))
            .ok_or(LoadFail::NotAllowed)?;
        live.downcast_ref().ok_or(LoadFail::NotAllowed)
    }
}
trait Erased: Send + Sync {
    fn load(
        &self,
        needs: Vec<Option<Tree>>,
        q: &Query,
        live: &Live,
    ) -> Option<Result<Loaded, LoadFail>>;
}
impl<L: Load> Erased for L {
    fn load(
        &self,
        needs: Vec<Option<Tree>>,
        q: &Query,
        live: &Live,
    ) -> Option<Result<Loaded, LoadFail>> {
        L::Needs::take(needs)
            .ok()
            .map(|n| Load::load(self, n, q, live))
    }
}
#[derive(Debug)]
pub enum Answer {
    Loaded(Loaded),
    /// These answers are missing, wrong, or not known before the run. Ask again when they are there.
    Waits(Vec<String>),
    Failed(LoadFail),
    /// What came does not fit the place: so many offers are no answers here, or the shape is none.
    Lied {
        dropped: usize,
        loaded: Option<Loaded>,
    },
    /// Nothing is loaded here, or the plugin with the loader is not installed.
    Nothing(String),
}
#[derive(Default)]
pub struct Loaders(BTreeMap<&'static str, Box<dyn Erased>>);
const MAX_OFFERS: usize = 1000;
impl Loaders {
    pub fn with<L: Load>(mut self, l: L) -> Loaders {
        self.0.entry(L::ID).or_insert(Box::new(l));
        self
    }
    /// `at`: a path in the document. It works on an unfinished one: only the needed answers count.
    pub fn ask(
        &self,
        form: &Form,
        look: &Look,
        kinds: &Kinds,
        doc: &Tree,
        at: &str,
        q: &Query,
        live: &Live,
    ) -> Answer {
        let (address, node) = place(form, doc, at);
        let Some(loads) = look.get(&address).and_then(|e| e.loads.as_ref()) else {
            return Answer::Nothing(address);
        };
        let Some(loader) = self.0.get(loads.id.as_str()) else {
            return Answer::Nothing(loads.id.clone());
        };
        let (_, clean, report) = look_at(form, kinds, doc.clone());
        let (mut have, mut waits) = (vec![], vec![]);
        for need in &loads.needs {
            let path = beside(need, &address, at);
            let under = |p: &str| p == path || p.starts_with(&format!("{path}/"));
            let known = !report.wrong.iter().any(|f| under(&f.path))
                && !report.waiting.keys().any(|p| under(p));
            match clean.at(&path).filter(|t| known && !t.is_null()) {
                Some(t) => have.push(Some(t.clone())),
                None => waits.push(path),
            }
        }
        if !waits.is_empty() {
            return Answer::Waits(waits);
        }
        match (
            loader.load(have, q, live),
            node.map(|n| &form.node(n).shape),
        ) {
            (None, _) => Answer::Nothing(loads.id.clone()),
            (Some(Err(e)), _) => Answer::Failed(e),
            (Some(Ok(Loaded::Shape(f))), Some(Shape::Cells)) => match seen_as(f) {
                Some(f) => Answer::Loaded(Loaded::Shape(f)),
                None => Answer::Lied {
                    dropped: 0,
                    loaded: None,
                },
            },
            (Some(Ok(Loaded::Page { mut offers, next })), Some(shape))
                if *shape != Shape::Cells =>
            {
                let all = offers.len();
                // Many answers may be loaded for one place: rows of a list of choices.
                let one = if let Shape::List(i) = shape {
                    Some(*i)
                } else {
                    node
                };
                offers.retain(|o| {
                    one.is_some_and(|n| alone(form, kinds, n, o.value.clone()).is_ok())
                });
                offers.truncate(MAX_OFFERS);
                let dropped = all - offers.len();
                let page = Loaded::Page { offers, next };
                if dropped == 0 {
                    Answer::Loaded(page)
                } else {
                    Answer::Lied {
                        dropped,
                        loaded: Some(page),
                    }
                }
            }
            _ => Answer::Lied {
                dropped: 0,
                loaded: None,
            },
        }
    }
}
/// Frozen: this is the form whose name is written beside the cells.
fn seen_as(f: Form) -> Option<Form> {
    let mut k = Kinds::core();
    let id = k.see(f).ok()?;
    k.seen(&id).cloned()
}
/// The needed address, in the row where the question stands.
fn beside(need: &str, address: &str, path: &str) -> String {
    let (mut a, mut p) = (address.split('/').skip(1), path.split('/').skip(1));
    let mut together = true;
    let mut out = String::new();
    for word in need.split('/').skip(1) {
        let (x, y) = (a.next(), p.next());
        together = together && x == Some(word);
        let y = y.filter(|_| together).unwrap_or(word);
        out = format!("{out}/{y}")
    }
    out
}
/// Whoever changes this answer has to ask these again, also those that hang on them (T6).
pub fn hang_on(look: &Look, address: &str) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    loop {
        let hit = |n: &String| n == address || out.contains(n);
        let more: Vec<String> = look
            .iter()
            .filter(|(a, e)| {
                !out.contains(*a) && e.loads.as_ref().is_some_and(|l| l.needs.iter().any(hit))
            })
            .map(|(a, _)| a.clone())
            .collect();
        if more.is_empty() {
            return out;
        }
        out.extend(more)
    }
}
/// The shape that was seen against the shape of today. It names every lost and every new column.
pub fn drift(kinds: &Kinds, seen: &str, now: &Form) -> Option<Vec<Gap>> {
    Some(
        plan(
            kinds,
            kinds.seen(seen)?,
            now,
            &Moves::default(),
            Goal::Upgrade,
        )
        .gaps,
    )
}
/// For the derive: the loader needs exactly these fields, in this order.
pub fn the<T>(_: &T) -> T {
    unreachable!("only its type is used")
}
pub fn needs<L: Load, S>(_: fn(&S) -> L::Needs) {}

/// The cells of a row whose columns came at run time, with the name of the shape that was seen.
#[derive(Clone, Debug, PartialEq)]
pub struct Cells {
    pub form: FormId,
    pub values: BTreeMap<String, Value>,
}
impl Ask for Cells {
    const TY: crate::Ty = crate::Ty::Cells;
    const ABSENT: crate::Absence = crate::Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        let mut o = crate::record(v)?;
        let form = String::take(o.remove("form"))?;
        let values = crate::record(o.remove("value"))?;
        Ok(Cells {
            form,
            values: values.into_iter().map(|(k, t)| (k, t.json())).collect(),
        })
    }
    fn tree(&self) -> Tree {
        serde_json::json!({"form": self.form, "value": self.values}).into()
    }
}
