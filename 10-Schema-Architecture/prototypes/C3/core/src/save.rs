//! The ratchet (from Worlds, where it was first built). An old mistake at an untouched value is a warning on
//! save and an error on activation. A new mistake is an error, also at a value that nobody touched.
use crate::check::*;
use crate::form::*;
use crate::kinds::Kinds;
use crate::tree::*;
use crate::vault::{Vault, submit};
use serde_json::Value;

#[derive(Debug)]
pub struct Saved {
    pub stored: Stored,
    /// Old mistakes that are still there. Not empty: it cannot be activated.
    pub warnings: Vec<Finding>,
}
#[derive(Debug)]
pub enum NotSaved {
    /// New mistakes only; the draft is sealed and can be shown.
    Wrong(Vec<Finding>, Box<Refused>),
    /// Places that name a secret that is not theirs.
    Secret(Vec<String>),
}
pub fn save(
    form: &Form,
    kinds: &Kinds,
    old: &Stored,
    edit: Tree,
    vault: &mut Vault,
) -> Result<Saved, NotSaved> {
    let (draft, now) = match check(form, kinds, edit) {
        Ok(v) => (v.draft().clone(), vec![]),
        Err(r) => (r.draft.clone(), r.report.wrong.clone()),
    };
    let before = match old.tree().map(|t| check(form, kinds, t)) {
        Ok(Err(r)) if r.draft.form() == old.form => Some((r.draft.tree().clone(), r.report.wrong)),
        _ => None,
    };
    let known = |f: &Finding| {
        before
            .as_ref()
            .is_some_and(|(t, w)| w.iter().any(|o| same(o, t, f, draft.tree())))
    };
    let (warnings, fresh): (Vec<_>, Vec<_>) = now.into_iter().partition(known);
    if !fresh.is_empty() {
        let mut report = Report::default();
        report.wrong = warnings;
        return Err(NotSaved::Wrong(fresh, Box::new(Refused { draft, report })));
    }
    match submit(old, &draft, vault) {
        Ok(stored) => Ok(Saved { stored, warnings }),
        Err(places) => Err(NotSaved::Secret(places)),
    }
}
/// The same mistake about the same answers. A row may have moved: then all of the row must be the same.
fn same(o: &Finding, old: &Tree, n: &Finding, new: &Tree) -> bool {
    if o.code != n.code || (o.params != n.params && o.code != "unique") {
        return false;
    }
    // A rule between fields has seen only its fields.
    let fields = |f: &Finding, t: &Tree| -> Option<Vec<Option<Tree>>> {
        let names = f.params["fields"].as_array()?;
        let t = t.at(&f.path).filter(|t| matches!(t, Tree::Object(_)))?;
        Some(
            names
                .iter()
                .filter_map(Value::as_str)
                .map(|p| t.at(p).cloned())
                .collect(),
        )
    };
    if o.path == n.path {
        return match (fields(o, old), fields(n, new)) {
            (Some(a), Some(b)) => a == b,
            _ => old.at(&o.path) == new.at(&n.path),
        };
    }
    let split = |p: &str| -> Option<(String, String)> {
        let i = p
            .split('/')
            .skip(1)
            .position(|s| s.parse::<usize>().is_ok())?;
        let mut parts = p.split('/').skip(1);
        let head: Vec<_> = parts.by_ref().take(i + 1).collect();
        Some((
            format!("/{}", head.join("/")),
            parts.collect::<Vec<_>>().join("/"),
        ))
    };
    let (Some((a, x)), Some((b, y))) = (split(&o.path), split(&n.path)) else {
        return false;
    };
    let list = |p: &str| p.rsplit_once('/').map(|(l, _)| l.to_owned());
    x == y && list(&a) == list(&b) && old.at(&a).is_some() && old.at(&a) == new.at(&b)
}
