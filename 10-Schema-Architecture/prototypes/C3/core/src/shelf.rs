//! The shelf: every form that a stored value names, and the moves between them. A form is known by
//! its content, so it can come from anywhere; a move is a claim, so it comes only from a build.
use crate::check::{Refused, check, settle};
use crate::form::*;
use crate::kinds::Kinds;
use crate::plan::{Goal, Plan};
use crate::table::{Edition, Moves};
use crate::tree::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Forms and the moves between them, as the storage keeps them.
#[derive(Clone, Default)]
pub struct Shelf {
    forms: BTreeMap<FormId, Arc<Form>>,
    edges: Vec<(FormId, FormId, Moves)>,
}
impl Shelf {
    pub fn put(&mut self, form: &Form) -> FormId {
        let id = form.id();
        self.forms
            .entry(id.clone())
            .or_insert_with(|| Arc::new(form.clone()));
        id
    }
    pub fn chain(&mut self, editions: &[Edition]) {
        for (i, e) in editions.iter().enumerate() {
            let to = self.put(&e.form);
            if let Some(old) = i.checked_sub(1).map(|i| editions[i].form.id())
                && old != to
            {
                self.edges.push((old, to, e.moves.clone()))
            }
        }
    }
    pub fn form(&self, id: &str) -> Option<&Form> {
        self.forms.get(id).map(|f| &**f)
    }
    /// The shortest way over the known moves, in either direction.
    fn route(&self, from: &str, to: &str) -> Option<Vec<(FormId, Moves)>> {
        let mut ways = vec![(from.to_owned(), vec![])];
        let mut seen = BTreeSet::from([from.to_owned()]);
        while !ways.is_empty() {
            if let Some((_, way)) = ways.iter().find(|(at, _)| at == to) {
                return Some(way.clone());
            }
            let mut next = vec![];
            for (at, way) in ways {
                for (a, b, m) in &self.edges {
                    let hop = match () {
                        _ if *a == at => (b.clone(), m.clone()),
                        _ if *b == at => (a.clone(), m.back()),
                        _ => continue,
                    };
                    if seen.insert(hop.0.clone()) {
                        let mut way = way.clone();
                        way.push(hop.clone());
                        next.push((hop.0, way))
                    }
                }
            }
            ways = next
        }
        None
    }
    /// `None`: a form is not here. "Cannot say" is never "fits".
    pub fn plan(&self, kinds: &Kinds, from: &str, to: &str) -> Option<Plan> {
        let (a, b) = (self.form(from)?, self.form(to)?);
        let way = self
            .route(from, to)
            .unwrap_or(vec![(to.into(), Moves::default())]);
        let way = way
            .iter()
            .map(|(id, m)| Some((self.form(id)?, m)))
            .collect::<Option<Vec<_>>>()?;
        Some(Plan::along(kinds, a, &way, b, Goal::Upgrade))
    }
    pub(crate) fn need(&self, id: &str) -> Result<&Form, String> {
        self.form(id)
            .ok_or_else(|| format!("the form {id} is not on the shelf"))
    }
    /// A form from outside: an import, another installation, a backup. Its name is the hash of its
    /// content, so nobody has to be trusted: a form that lies about its name is refused, and a form
    /// that is not sound too. An import cannot bring moves.
    pub fn take_in(&mut self, kinds: &Kinds, named: &str, form: &Value) -> Result<FormId, String> {
        let form = Form::from_json(form)?
            .freeze(kinds)
            .map_err(|f| format!("not sound: {f:?}"))?;
        match form.id() == named {
            true => Ok(self.put(&form)),
            false => Err(format!("it says {named} and is {}", form.id())),
        }
    }
    /// The forms that this document needs to be read and run, and those of them that are missing.
    pub fn needed(&self, doc: &Stored) -> (BTreeSet<FormId>, BTreeSet<FormId>) {
        let mut all: BTreeSet<FormId> = doc.forms().into_iter().map(str::to_owned).collect();
        if let (Some(form), Ok(tree)) = (self.form(&doc.form), doc.tree()) {
            tree.walk("", &mut |p, t| {
                let cells = crate::vault::place(form, &tree, p)
                    .1
                    .is_some_and(|at| form.node(at).shape == Shape::Cells);
                if let (true, Some(Tree::Leaf(Value::String(id)))) = (cells, t.at("/form")) {
                    all.insert(id.clone());
                }
            })
        }
        let missing = all
            .iter()
            .filter(|id| self.form(id).is_none())
            .cloned()
            .collect();
        (all, missing)
    }
    /// What the worker takes along. Nothing starts whose forms are not all here, so a run never
    /// needs the shelf again: whatever is collected or lost later, `late` has its form in the pack.
    pub fn pack(&self, doc: &Stored) -> Result<Pack, BTreeSet<FormId>> {
        self.pack_for(doc, &doc.form)
    }
    /// The same for a reader who has another form of it, an older build for example: the forms and the
    /// moves on the way to his are in the pack.
    pub fn pack_for(&self, doc: &Stored, reader: &str) -> Result<Pack, BTreeSet<FormId>> {
        // What is only kept is not needed for a run.
        let (mut all, missing) = self.needed(&Stored {
            kept: vec![],
            ..doc.clone()
        });
        if !missing.is_empty() {
            return Err(missing);
        }
        all.extend(self.form(reader).map(|_| reader.to_owned()));
        for id in all.clone() {
            all.extend(
                self.route(&id, &doc.form)
                    .into_iter()
                    .flatten()
                    .map(|(id, _)| id),
            )
        }
        let forms = all
            .iter()
            .filter_map(|id| Some((id.clone(), self.form(id)?.to_json())))
            .collect();
        let edges = self
            .edges
            .iter()
            .filter(|(a, b, _)| all.contains(a) && all.contains(b))
            .cloned()
            .collect();
        Ok(Pack {
            doc: doc.clone(),
            forms,
            edges,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pack {
    pub doc: Stored,
    forms: BTreeMap<FormId, Value>,
    edges: Vec<(FormId, FormId, Moves)>,
}
impl Pack {
    /// In the worker. Every form is compared with its name again.
    pub fn unpack(self, kinds: &mut Kinds) -> Result<(Shelf, Stored), String> {
        let mut shelf = Shelf {
            edges: self.edges,
            ..Shelf::default()
        };
        for (id, form) in &self.forms {
            let form = Form::from_json(form)?;
            if form.id() != *id {
                return Err(format!("{id} is not its content"));
            }
            shelf.put(&form);
        }
        let cells: Vec<Form> = shelf
            .needed(&self.doc)
            .0
            .iter()
            .filter_map(|id| shelf.form(id).cloned())
            .collect();
        // Shapes of cells are known by the kinds; a form that is no such shape is not one of them.
        cells.into_iter().for_each(|f| drop(kinds.see(f)));
        Ok((shelf, self.doc))
    }
}
/// A document whose form is not here. Every value could be a secret, so only places and sorts of
/// values are told. The repair: the plugin that has the form, or the form alone from anywhere.
pub fn outline(doc: &Stored) -> Vec<(String, &'static str)> {
    let mut out = vec![];
    if let Ok(tree) = doc.tree() {
        tree.walk("", &mut |p, t| {
            let sort = match t {
                Tree::Leaf(Value::Null) => "nothing",
                Tree::Leaf(Value::Bool(_)) => "yes or no",
                Tree::Leaf(Value::Number(_)) => "a number",
                Tree::Leaf(_) => "a text",
                Tree::List(_) => "a list",
                Tree::Object(_) => "a record",
                Tree::Sealed(_) => "a secret",
                Tree::From(s) if s.is_computed() => "an expression",
                Tree::From(_) => "a component or a secret",
            };
            out.push((p.to_owned(), sort))
        })
    }
    out
}
/// The form is lost for ever and a person says "read it as this one". It must be right there; its
/// secrets stay closed, because they are bound to the form that is lost.
pub fn adopt(shelf: &Shelf, kinds: &Kinds, doc: &Stored, form: &Form) -> Result<Stored, Refused> {
    let tree = doc.tree().unwrap_or(Tree::object());
    let valid = check(form, kinds, tree)?;
    if shelf.form(&doc.form).is_some() {
        let mut report = crate::Report::default();
        report.wrong("", "its_form_is_here", json!({"form": doc.form}));
        return Err(Refused {
            draft: valid.draft().clone(),
            report,
        });
    }
    Ok(Stored {
        form: form.id(),
        ..doc.clone()
    })
}

/// An upgraded document, checked by the form of today; `late` for the results of its expressions.
pub fn settle_moved(
    shelf: &Shelf,
    form: &Form,
    kinds: &Kinds,
    valid: &crate::Valid,
    results: &BTreeMap<String, Value>,
) -> Result<crate::Ready, Refused> {
    let to = form.id();
    settle(form, kinds, valid, results, &|s, v| {
        let plan = shelf
            .plan(kinds, &s.form, &to)
            .ok_or("a form is not on the shelf")?;
        plan.late(kinds, &s.at, v)
    })
}
