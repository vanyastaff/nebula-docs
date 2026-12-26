//! Secrets at rest. A secret has a name of its own (`id`) AND places where it may stand: a form and
//! an address in it (`/lines/*/token`, `/auth/basic/password`). A name alone could be carried to
//! another field; an address alone is taken over by the next row.
use crate::check::{Refused, Valid, check};
use crate::form::*;
use crate::kinds::{GIVEN_FOR, Kinds};
use crate::plan::Gap;
use crate::shelf::Shelf;
use crate::tree::{From, *};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The address of a path: a row is `*`, the content of an alternative is its tag, `?` while the tag
/// is computed. And the node that declares it.
pub fn place(form: &Form, doc: &Tree, path: &str) -> (String, Option<At>) {
    let (mut at, mut t, mut out) = (Some(0), Some(doc), String::new());
    // The scope that the last key belongs to, what stands there, and the way from it.
    let (mut scope, mut home, mut rel) = (Some(0), Some(doc), String::new());
    let mut mine: Option<String> = None;
    for key in path.split('/').skip(1) {
        let here = t;
        if rel.is_empty() {
            (scope, home) = (at, t)
        }
        t = t.and_then(|t| t.at(&format!("/{key}")));
        let mut last = None;
        let (word, next) = match at.map(|at| &form.node(at).shape) {
            Some(Shape::List(i)) => ("*".to_owned(), Some(*i)),
            // A row has a number that means nothing; a key of a dictionary is chosen by somebody,
            // and in `host -> token` it says to whom the token goes.
            Some(Shape::Map(i)) => (key.to_owned(), Some(*i)),
            Some(Shape::Record(asks)) => {
                let k = unesc(key);
                let slot = asks.iter().find(|a| a.key == k);
                last = Some(format!("{rel}/{key}"));
                rel = match slot {
                    Some(a) if form.is_group(a) => format!("{rel}/{key}"),
                    _ => String::new(),
                };
                (key.to_owned(), slot.map(|a| a.shape))
            }
            Some(Shape::OneOf(arms)) if key == "value" => {
                let mode = here.and_then(|t| t.at("/mode")).map(Tree::json);
                match arms.iter().find(|a| Some(json!(a.tag)) == mode) {
                    Some(a) => (a.tag.clone(), a.of),
                    None => ("?".into(), None),
                }
            }
            _ => (key.to_owned(), None),
        };
        out = format!("{out}/{word}");
        at = next;
        mine = last
    }
    // `given_for`: the neighbours belong to the place. One that is computed is known by its text.
    if let (Some(rel), Some(scope), Some(home)) = (mine, scope, home) {
        for c in form.node(scope).checks.iter().filter(|c| c.id == GIVEN_FOR) {
            let names = crate::kinds::names(&c.args);
            if names.first() == Some(&rel.as_str()) {
                for n in &names[1..] {
                    let near = home.at(n).map(|t| json!({"is": t.json(), "from": t.sources()}));
                    out = format!("{out} with {n} = {}", near.unwrap_or_default())
                }
            }
        }
    }
    (out, at)
}

/// A document in which everything that can be a secret is sealed. Only `check` makes it, right or
/// wrong. It is the only thing that can be stored.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub(crate) form: FormId,
    pub(crate) tree: Tree,
    /// path -> address, for the sealed and the held ones.
    pub(crate) places: BTreeMap<String, String>,
    pub(crate) aside: Vec<String>,
}
impl std::ops::Deref for Sealed {
    type Target = Tree;
    fn deref(&self) -> &Tree {
        &self.tree
    }
}
#[derive(Clone, Debug)]
struct Locked {
    secret: Secret,
    places: BTreeSet<(FormId, String)>,
}
#[derive(Clone, Debug, Default)]
pub struct Vault {
    /// A name is never given twice, not even after its secret is gone. (A real one is random.)
    next: u64,
    held: BTreeMap<String, Locked>,
}
impl Vault {
    pub fn new() -> Vault {
        Vault::default()
    }
    pub fn len(&self) -> usize {
        self.held.len()
    }
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
    /// For whoever moves secrets into the vault by hand (an import, a fixture).
    pub fn lock(&mut self, secret: Secret, form: &str, address: &str) -> String {
        self.next += 1;
        let id = format!("s{}", self.next);
        let places = [(form.to_owned(), address.to_owned())].into();
        self.held.insert(id.clone(), Locked { secret, places });
        id
    }
    fn fits(&self, id: &str, form: &str, address: &str) -> bool {
        self.held
            .get(id)
            .is_some_and(|l| l.places.contains(&(form.to_owned(), address.to_owned())))
    }
    /// Takes a secret back from every document at once. Its name is never given again.
    pub fn revoke(&mut self, id: &str) -> bool {
        self.held.remove(id).is_some()
    }
    /// Throws away what no stored document names. The caller has looked at ALL kept versions; saving
    /// one version never deletes, because another one may still run.
    pub fn sweep(&mut self, all: &[&Stored]) {
        let live: BTreeSet<&str> = all
            .iter()
            .flat_map(|s| &s.sources)
            .filter_map(|p| held(&p.source))
            .collect();
        self.held.retain(|id, _| live.contains(id.as_str()))
    }
}
fn held(s: &Source) -> Option<&str> {
    if let From::Held { id } = &s.from {
        Some(id)
    } else {
        None
    }
}
impl Sealed {
    pub fn form(&self) -> &str {
        &self.form
    }
    pub fn tree(&self) -> &Tree {
        &self.tree
    }
    fn is_aside(&self, path: &str) -> bool {
        self.aside.iter().any(|a| {
            path.strip_prefix(a.as_str())
                .is_some_and(|r| r.is_empty() || r.starts_with('/'))
        })
    }
    /// A new document. It cannot name a secret that it has not brought: `Err` holds such places.
    pub fn stow(self, kept: Vec<Kept>, vault: &mut Vault) -> Result<Stored, Vec<String>> {
        self.put_away(kept, vault, &|_, _, _| false)
    }
    fn put_away(
        self,
        kept: Vec<Kept>,
        vault: &mut Vault,
        may: &dyn Fn(&Vault, &str, &str) -> bool,
    ) -> Result<Stored, Vec<String>> {
        let (mut bad, mut seen) = (vec![], BTreeSet::new());
        for (path, address) in &self.places {
            let Some(Tree::From(s)) = self.tree.at(path) else {
                continue;
            };
            let Some(id) = held(s) else { continue };
            // One name stands once: a copy would send one secret to two places.
            if !may(vault, path, address) || !seen.insert(id.to_owned()) {
                bad.push(path.clone())
            }
        }
        if !bad.is_empty() {
            return Err(bad);
        }
        let mut tree = self.tree;
        for (path, address) in &self.places {
            let Some(t) = tree.at_mut(path) else { continue };
            let Tree::Sealed(s) = t else { continue };
            *t = match s.is_junk() {
                // What was no text is not kept: the person types it again.
                true => Tree::Leaf(Value::Null),
                false => Tree::From(
                    From::Held {
                        id: vault.lock(s.clone(), &self.form, address),
                    }
                    .into(),
                ),
            }
        }
        Ok(Stored {
            form: self.form,
            data: tree.json(),
            sources: tree.sources(),
            kept,
        })
    }
}

/// The edit form of a stored thing: every secret is a `held` entry. It has no text to show.
pub fn disclose(stored: &Stored) -> (Value, Vec<String>) {
    let places = stored
        .sources
        .iter()
        .filter(|p| held(&p.source).is_some())
        .map(|p| p.path.clone())
        .collect();
    (
        json!({"form": stored.form, "data": stored.data, "sources": stored.sources}),
        places,
    )
}
/// The edit comes back. A `held` entry must be one that this document had, and it must stand where
/// it is bound: a row may move, a field may not borrow the secret of another one. Where the place
/// does not apply, the entry may stay as it is; it opens nowhere.
pub fn submit(old: &Stored, edit: &Sealed, vault: &mut Vault) -> Result<Stored, Vec<String>> {
    if edit.form != old.form {
        return Err(vec!["another form: upgrade first".into()]);
    }
    let had: BTreeSet<String> = old
        .sources
        .iter()
        .filter_map(|p| held(&p.source).map(str::to_owned))
        .collect();
    let may = |v: &Vault, path: &str, address: &str| {
        let id = match edit.tree.at(path) {
            Some(Tree::From(s)) => held(s).unwrap_or_default(),
            _ => return false,
        };
        had.contains(id) && (v.fits(id, &edit.form, address) || edit.is_aside(path))
    };
    edit.clone().put_away(old.kept.clone(), vault, &may)
}
/// Secrets from the vault, just before the run. A name that stands where it is not bound stays
/// closed; if the place counts, that is an error with its path.
pub fn open(
    stored: &Stored,
    form: &Form,
    kinds: &Kinds,
    vault: &Vault,
) -> Result<Tree, Vec<String>> {
    if form.id() != stored.form {
        return Err(vec!["another form".into()]);
    }
    let mut doc = stored.tree().map_err(|e| vec![e])?;
    let sealed = match check(form, kinds, doc.clone()) {
        Ok(v) => v.draft().clone(),
        Err(r) => r.draft,
    };
    let mut closed = vec![];
    for (path, address) in &sealed.places {
        let Some(t) = doc.at_mut(path) else { continue };
        let Tree::From(s) = &*t else { continue };
        let Some(id) = held(s) else { continue };
        match vault
            .held
            .get(id)
            .filter(|_| vault.fits(id, &stored.form, address))
        {
            Some(l) => *t = Tree::Sealed(l.secret.clone()),
            None if sealed.is_aside(path) => {}
            None => closed.push(path.clone()),
        }
    }
    if closed.is_empty() {
        Ok(doc)
    } else {
        Err(closed)
    }
}

/// A stored document after an upgrade, with its secrets bound to their new places.
#[derive(Debug)]
pub struct Moved {
    pub stored: Stored,
    pub gaps: Vec<Gap>,
    pub now: Result<Valid, Refused>,
}
/// Only the server moves a document to another form, and only this function follows with the vault:
/// a secret that the plan carried from A to B may stand at B.
pub fn upgrade(
    shelf: &Shelf,
    kinds: &Kinds,
    stored: &Stored,
    to: &str,
    vault: &mut Vault,
) -> Result<Moved, String> {
    let (old, new) = (shelf.need(&stored.form)?, shelf.need(to)?);
    let plan = shelf
        .plan(kinds, &stored.form, to)
        .ok_or("no way between the forms")?;
    let before = match check(old, kinds, stored.tree()?) {
        Ok(v) => v.draft().clone(),
        Err(r) => r.draft,
    };
    let (tree, kept) = plan.apply(kinds, stored.tree()?, stored.kept.clone())?;
    let now = check(new, kinds, tree);
    let after = match &now {
        Ok(v) => v.draft().clone(),
        Err(r) => r.draft.clone(),
    };
    let ids = |s: &Sealed| -> Vec<(String, String)> {
        let one = |(p, a): (&String, &String)| match s.tree.at(p) {
            Some(Tree::From(f)) => held(f).map(|id| (id.to_owned(), a.clone())),
            _ => None,
        };
        s.places.iter().filter_map(one).collect()
    };
    let was = ids(&before);
    for (id, address) in ids(&after) {
        let right = was
            .iter()
            .any(|(i, a)| *i == id && vault.fits(&id, &stored.form, a));
        if let Some(l) = vault.held.get_mut(&id).filter(|_| right) {
            l.places.insert((to.to_owned(), address));
        }
    }
    // Whatever was not bound before is not bound now; `open` will say so.
    let stored = after
        .put_away(kept, vault, &|_, _, _| true)
        .map_err(|p| format!("one secret at two places: {p:?}"))?;
    Ok(Moved {
        stored,
        gaps: plan.gaps,
        now,
    })
}
