//! Sealing: before anything is judged, shown or stored, every value that can be a secret is sealed.
//! The rule: whoever could have declared this place is asked. If one of them says `secret`, the
//! value is sealed, whatever its shape is; if nobody declares it and the form asks for a secret
//! somewhere, it may be one that lost its way, and it is sealed too.
use crate::form::*;
use crate::tree::{From, *};
use serde_json::Value;

/// Which nodes have a secret at or below them.
pub(crate) fn hides(form: &Form) -> Vec<bool> {
    let mut hides: Vec<bool> = form
        .nodes
        .iter()
        .map(|n| n.shape.is_secret())
        .collect();
    loop {
        let mut more = false;
        for (i, n) in form
            .nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| !hides[*i])
            .collect::<Vec<_>>()
        {
            let below = n.shape.kids().iter().any(|i| hides[*i]);
            hides[i] |= below;
            more |= below
        }
        if !more {
            return hides;
        }
    }
}
pub(crate) fn seal(form: &Form, at: At, t: &mut Tree) {
    let hides = hides(form);
    if hides.iter().any(|h| *h) {
        Sealer { form, hides }.go(vec![at], t)
    }
}
struct Sealer<'a> {
    form: &'a Form,
    hides: Vec<bool>,
}
impl Sealer<'_> {
    /// `who`: every node that could have declared this place, each once, so nothing multiplies.
    fn go(&self, mut who: Vec<At>, t: &mut Tree) {
        who.sort_unstable();
        who.dedup();
        let shapes = || who.iter().map(|n| &self.form.node(*n).shape);
        let secret = shapes().any(Shape::is_secret);
        match t {
            Tree::Leaf(Value::Null) | Tree::Sealed(_) => return,
            Tree::From(s) => {
                // No expression may stand in the place of a secret, so its text may be one.
                if secret
                    && shapes().all(Shape::is_secret)
                    && let From::Expression { text } | From::Template { text } = &mut s.from
                {
                    text.clear()
                }
                return;
            }
            Tree::Leaf(Value::String(s)) if secret => {
                *t = Tree::Sealed(Secret::new(std::mem::take(s)));
                return;
            }
            _ => {}
        }
        if secret {
            return *t = Tree::Sealed(Secret::junk());
        }
        if shapes().any(|s| matches!(s, Shape::Open | Shape::Cells)) {
            return;
        }
        let (list, object) = (matches!(t, Tree::List(_)), matches!(t, Tree::Object(_)));
        // No wildcard: a new shape says here what JSON it is.
        let fits = |s: &Shape| match s {
            Shape::List(_) => list,
            Shape::Map(_) | Shape::Record(_) | Shape::OneOf(_) => object,
            Shape::Text
            | Shape::Int
            | Shape::Number
            | Shape::Bool
            | Shape::Secret
            | Shape::Use(_)
            | Shape::Choice(_) => !list && !object,
            Shape::Open | Shape::Cells => true,
        };
        if !shapes().any(fits) {
            // Something with keys or rows where one value belongs can hold anything, a secret too.
            if list || object || who.is_empty() || who.iter().any(|n| self.hides[*n]) {
                *t = Tree::Sealed(Secret::junk())
            }
            return;
        }
        match t {
            Tree::List(l) => {
                let to: Vec<At> = shapes()
                    .filter_map(|s| {
                        if let Shape::List(i) = s {
                            Some(*i)
                        } else {
                            None
                        }
                    })
                    .collect();
                l.iter_mut().for_each(|t| self.go(to.clone(), t))
            }
            Tree::Object(o) => {
                let mode = match o.get("mode") {
                    Some(Tree::Leaf(Value::String(m))) => Some(m.clone()),
                    _ => None,
                };
                for (k, t) in o {
                    let mut to: Vec<At> = vec![];
                    let mut plain = false;
                    let mut content = vec![];
                    for (n, s) in who.iter().zip(shapes()) {
                        match s {
                            Shape::Map(i) => to.push(*i),
                            Shape::Record(asks) => {
                                let own = asks.iter().find(|a| a.key == *k).map(|a| a.shape);
                                plain |= own.is_none() && self.form.node(*n).rest;
                                to.extend(own)
                            }
                            // The tag: a known one, a computed one, or something that is no tag.
                            Shape::OneOf(arms) if k == "mode" => {
                                let known = mode
                                    .as_ref()
                                    .is_some_and(|m| arms.iter().any(|a| a.tag == *m));
                                plain |= known || !self.hides[*n] || matches!(t, Tree::From(_))
                            }
                            Shape::OneOf(arms) if k == "value" => content.push(arms),
                            _ => {}
                        }
                    }
                    if plain {
                        continue;
                    }
                    if content.is_empty() {
                        self.go(to, t);
                        continue;
                    }
                    let here: Vec<At> = content
                        .iter()
                        .filter_map(|arms| arms.iter().find(|a| Some(&a.tag) == mode.as_ref())?.of)
                        .collect();
                    let all: Vec<At> = content
                        .iter()
                        .flat_map(|arms| arms.iter().filter_map(|a| a.of))
                        .collect();
                    let record = |n: &At| matches!(self.form.node(*n).shape, Shape::Record(_));
                    match t {
                        // A key that the chosen alternative does not have is judged by the others.
                        Tree::Object(inner) if !here.is_empty() && here.iter().all(record) => {
                            for (k, t) in inner {
                                let own: Vec<At> =
                                    here.iter().filter_map(|n| key(self.form, *n, k)).collect();
                                if own.is_empty() && here.iter().any(|n| self.form.node(*n).rest) {
                                    continue;
                                }
                                let who = if own.is_empty() {
                                    all.iter().filter_map(|n| key(self.form, *n, k)).collect()
                                } else {
                                    own
                                };
                                self.go(who, t)
                            }
                        }
                        t if !here.is_empty() => self.go(here, t),
                        t => self.go(all, t),
                    }
                }
            }
            _ => {}
        }
    }
}
pub(crate) fn key(form: &Form, at: At, k: &str) -> Option<At> {
    match &form.node(at).shape {
        Shape::Record(asks) => asks.iter().find(|a| a.key == k).map(|a| a.shape),
        _ => None,
    }
}
