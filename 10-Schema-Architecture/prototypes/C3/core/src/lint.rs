//! Mistakes of a form, all at once. The derive has made most of them impossible; a form made at
//! run time has only this.
use crate::form::*;
use crate::kinds::{Fault, Kinds, On};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MAX_NODES: usize = 4096;

pub fn lint(form: &Form, kinds: &Kinds) -> Vec<Fault> {
    let mut l = Lint {
        form,
        kinds,
        out: vec![],
        seen: BTreeSet::new(),
    };
    if form.nodes.len() > MAX_NODES {
        return vec![Fault::new("too_many_nodes", json!(form.nodes.len()))];
    }
    l.out.extend(kinds.faults().iter().cloned());
    l.node(0, "", &mut vec![], &mut vec![], false);
    if l.out.is_empty() {
        l.defaults()
    }
    l.out
}
struct Lint<'a> {
    form: &'a Form,
    kinds: &'a Kinds,
    out: Vec<Fault>,
    seen: BTreeSet<At>,
}
impl<'a> Lint<'a> {
    fn on(&self, at: At, c: &Check) -> On<'a> {
        let shape = &self.form.node(at).shape;
        let scope = if let Shape::List(i) = shape { *i } else { at };
        let places = self.form.places(scope);
        let names = c.args["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        let one = |f: &str| {
            let node = places.iter().find(|(p, _)| p == f)?.1.ask.shape;
            Some((
                &self.form.node(node).shape,
                self.kinds.unit(self.form, node),
            ))
        };
        On {
            shape,
            fields: names.filter_map(one).collect(),
        }
    }
    fn say(&mut self, code: &str, at: &str, what: Value) {
        self.out
            .push(Fault::new(code, json!({"at": at, "what": what})))
    }
    /// `open`: nodes on the way here, with the number of scopes above them.
    fn node(
        &mut self,
        at: At,
        path: &str,
        scopes: &mut Vec<At>,
        open: &mut Vec<(At, usize)>,
        group: bool,
    ) {
        if !self.seen.insert(at) {
            return;
        }
        let n = self.form.node(at);
        open.push((at, scopes.len()));
        for c in &n.checks {
            let Some(kind) = self.kinds.of(c) else {
                self.say("unknown_check", path, json!(c.id));
                continue;
            };
            if let Err(why) = kind.accepts(&c.args, &self.on(at, c)) {
                self.say(
                    "the_check_does_not_stand_here",
                    path,
                    json!({"id": c.id, "args": c.args, "why": why}),
                )
            } else if c.id.contains('.') {
                if n.shape.is_secret() {
                    self.say("a_stranger_reads_a_secret", path, json!(c.id))
                }
                if let Err(why) = crate::kinds::honest(kind, &c.args) {
                    self.say("a_check_breaks_its_word", path, json!({"id": c.id, "why": why}))
                }
            }
        }
        match &n.shape {
            Shape::List(i) | Shape::Map(i) => {
                self.node(*i, &format!("{path}/*"), scopes, open, false)
            }
            Shape::OneOf(arms) => {
                let mut tags = BTreeSet::new();
                for a in arms {
                    if !tags.insert(&a.tag) {
                        self.say("same_tag", path, json!(a.tag))
                    }
                    if let Some(of) = a.of {
                        self.node(of, &format!("{path}/{}", a.tag), scopes, open, false)
                    }
                }
            }
            Shape::Record(asks) => {
                if n.rest
                    && asks
                        .iter()
                        .any(|a| crate::plan::holds(self.form, a.shape, &|s| s.is_secret()))
                {
                    self.say("a_secret_beside_open_keys", path, json!(null))
                }
                if !group {
                    scopes.push(at);
                    for (p, place) in self.form.places(at) {
                        for c in place.ask.conds() {
                            self.condition(c, &format!("{path}{p}"), &p, scopes, open)
                        }
                    }
                    for c in &n.checks {
                        for f in c.args["fields"].as_array().into_iter().flatten() {
                            let f = f.as_str().unwrap_or_default();
                            if !self.form.places(at).iter().any(|(p, _)| p == f) {
                                self.say("no_such_field", path, json!(f))
                            }
                        }
                    }
                }
                let mut keys = BTreeSet::new();
                for a in asks {
                    if a.key.is_empty() || a.key.contains(['/', '~', '*']) || !keys.insert(&a.key) {
                        self.say("bad_or_same_key", path, json!(a.key))
                    }
                    let group = self.form.is_group(a);
                    self.node(a.shape, &format!("{path}/{}", a.key), scopes, open, group)
                }
                if !group {
                    scopes.pop();
                }
            }
            _ => {}
        }
        open.pop();
    }
    fn condition(&mut self, c: &Cond, at: &str, own: &str, scopes: &[At], open: &[(At, usize)]) {
        if let Err(why) = patterns(c) {
            self.say("no_pattern", at, json!(why))
        }
        let mut reads = vec![];
        c.reads(&mut reads);
        // A node that the form comes back to has more than one outside.
        let mut into = BTreeSet::new();
        for n in &self.form.nodes {
            match &n.shape {
                Shape::List(i) | Shape::Map(i) => drop(into.insert(*i)),
                Shape::Record(a) => into.extend(a.iter().map(|a| a.shape)),
                Shape::OneOf(a) => into.extend(a.iter().filter_map(|a| a.of)),
                _ => {}
            }
        }
        let back = |at: At| {
            self.form
                .nodes
                .iter()
                .enumerate()
                .any(|(i, n)| i > at && points(n, at))
        };
        for r in reads {
            let Some(depth) = scopes.len().checked_sub(1 + r.up) else {
                self.say("reads_nothing", at, json!(r));
                continue;
            };
            if r.up > 0 && open.iter().any(|(n, d)| *d > depth && back(*n)) {
                self.say("reads_out_of_a_recursion", at, json!(r));
                continue;
            }
            let places = self.form.places(scopes[depth]);
            let Some((_, p)) = places.iter().find(|(p, _)| *p == r.path) else {
                self.say("reads_nothing", at, json!(r));
                continue;
            };
            let shape = &self.form.node(p.ask.shape).shape;
            for v in ordered(c, r) {
                if self.kinds.rank(self.form, p.ask.shape, v).is_none() {
                    let what = json!({"reads": r.path, "with": v});
                    self.say("compares_with_no_answer", at, what)
                }
            }
            // A condition on an answer that nobody can give is never true, and nobody would notice.
            for v in compared(c, r) {
                let known = match shape {
                    Shape::Choice(o) => o.iter().any(|o| *v == json!(o)),
                    Shape::OneOf(a) => a.iter().any(|a| *v == json!(a.tag)),
                    Shape::Bool => v.is_boolean(),
                    Shape::Text => v.is_string(),
                    Shape::Int | Shape::Number => v.is_number(),
                    _ => true,
                };
                if !known {
                    self.say(
                        "compares_with_no_answer",
                        at,
                        json!({"reads": r.path, "with": v}),
                    )
                }
            }
            let hidden = matches!(shape, Shape::Secret | Shape::Use(_));
            if hidden && !only_given(c, r) {
                self.say("secret_decides", at, json!(r))
            }
            if r.up == 0 && self.leads_to(scopes[depth], &r.path, own, 0) {
                self.say("decides_about_itself", at, json!(r))
            }
        }
    }
    fn leads_to(&self, scope: At, from: &str, to: &str, n: usize) -> bool {
        if from == to || n > 64 {
            return true;
        }
        let mut reads = vec![];
        let places = self.form.places(scope);
        if let Some((_, p)) = places.iter().find(|(p, _)| p == from) {
            p.ask.conds().for_each(|c| c.reads(&mut reads))
        }
        reads
            .iter()
            .filter(|r| r.up == 0)
            .any(|r| self.leads_to(scope, &r.path, to, n + 1))
    }
    /// A default is an answer: it must be right by itself.
    fn defaults(&mut self) {
        for (path, at) in self.form.addresses() {
            let Shape::Record(asks) = &self.form.node(at).shape else {
                continue;
            };
            for a in asks {
                if matches!(a.absent, Absent::Means(_))
                    && crate::plan::holds(self.form, a.shape, &|s| s.is_secret())
                    && !matches!(
                        self.form.node(a.shape).shape,
                        Shape::OneOf(_) | Shape::List(_) | Shape::Map(_)
                    )
                {
                    self.out.push(Fault::new(
                        "a_secret_has_a_default",
                        json!({"at": format!("{path}/{}", a.key)}),
                    ))
                } else if let Absent::Means(v) = &a.absent
                    && let Err(r) = crate::check::alone(self.form, self.kinds, a.shape, v.clone())
                {
                    let why: Vec<_> = r.wrong.iter().map(|f| &f.code).collect();
                    self.out.push(Fault::new(
                        "default_does_not_fit",
                        json!({"at": format!("{path}/{}", a.key), "why": why}),
                    ))
                }
            }
        }
    }
}
fn points(n: &Node, to: At) -> bool {
    n.shape.kids().contains(&to)
}
/// The values that a condition compares by order.
fn ordered<'c>(c: &'c Cond, r: &Read) -> Vec<&'c Value> {
    match c {
        Cond::Order(x, _, v) if x == r => vec![v],
        Cond::Not(c) => ordered(c, r),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().flat_map(|c| ordered(c, r)).collect(),
        _ => vec![],
    }
}
/// Not faults: places where the author has to decide something, for his test (`advice` of an edition).
/// A secret that stands beside the address it is sent to is sent wherever that address points.
pub fn advise(form: &Form) -> Vec<Fault> {
    let mut out = vec![];
    let addressed = |key: &str, at: At| {
        let n = form.node(at);
        let word = ["url", "uri", "host", "endpoint", "server", "address", "domain"];
        let like = |s: &str| s.contains("https?://") || s.contains(r#""is":"url""#);
        matches!(n.shape, Shape::Use(_))
            || matches!(n.shape, Shape::Text)
                && (word.iter().any(|w| key.to_lowercase().split('_').any(|k| k == *w))
                    || n.checks.iter().any(|c| like(&c.args.to_string())))
    };
    for (path, at) in form.addresses() {
        if !matches!(form.node(at).shape, Shape::Record(_)) {
            continue;
        }
        let places = form.places(at);
        let bound = |p: &str| {
            let checks = form.node(at).checks.iter();
            let mut mine = checks.filter(|c| c.id == crate::kinds::GIVEN_FOR);
            mine.any(|c| crate::kinds::names(&c.args).first() == Some(&p))
        };
        for (p, place) in &places {
            if !form.node(place.ask.shape).shape.is_secret() || bound(p) {
                continue;
            }
            let near = places
                .iter()
                .find(|(_, q)| !q.group && addressed(&q.ask.key, q.ask.shape));
            if let Some((q, _)) = near {
                let what = json!({"secret": format!("{path}{p}"), "beside": format!("{path}{q}"), "say": "rule(given_for(secret, neighbour))"});
                out.push(Fault::new("a_secret_beside_an_address", what))
            }
        }
    }
    out
}
fn compared<'c>(c: &'c Cond, r: &Read) -> Vec<&'c Value> {
    match c {
        Cond::Is(x, vs) if x == r => vs.iter().collect(),
        Cond::Not(c) => compared(c, r),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().flat_map(|c| compared(c, r)).collect(),
        _ => vec![],
    }
}
fn only_given(c: &Cond, r: &Read) -> bool {
    match c {
        Cond::Given(_) | Cond::Lost => true,
        Cond::Is(x, _) | Cond::Matches(x, _) | Cond::Order(x, ..) => x != r,
        Cond::Not(c) => only_given(c, r),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().all(|c| only_given(c, r)),
    }
}
fn patterns(c: &Cond) -> Result<(), String> {
    match c {
        Cond::Matches(_, re) => crate::kinds::regex_of(re).map(drop),
        Cond::Not(c) => patterns(c),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().try_for_each(patterns),
        _ => Ok(()),
    }
}
