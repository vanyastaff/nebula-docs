//! The form: an immutable document. Its name is the hash of its content. It knows no label.
use crate::kinds::{Fault, Kinds};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub type At = usize;
pub type FormId = String;

/// A graph of nodes: a recursive form points back. Node 0 is the root.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Form {
    pub(crate) nodes: Vec<Node>,
    /// Not zero when the content is that of an older form and the meaning is not.
    pub(crate) era: u32,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub shape: Shape,
    /// Limits, rules between fields and the names of strangers' kinds: all are `id` + data.
    pub checks: Vec<Check>,
    /// What may come from outside, here and below.
    pub outside: Outside,
    /// `""` is an answer here. Everywhere else an owed text or secret has at least one character:
    /// a browser sends `""` for a box that nobody touched.
    pub empty: bool,
    /// Only on a record: keys that the form does not name may stand here too, as open data (T14).
    pub rest: bool,
}
/// Three states of "from outside". A program computes, a reference hands data over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outside {
    /// Programs (expression, template) and data of another node.
    Anything,
    /// `fixed`: data of another node, but no program.
    Data,
    /// `by_hand`: nothing. What stands here was written by the author of the workflow.
    Nothing,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    Text,
    Int,
    Number,
    Bool,
    Open,
    Secret,
    /// A record whose form came at run time: `{"form": id, "value": {..}}`. The id names the shape
    /// that was seen, so the trace is in the data and the shape is a form like any other (S9).
    Cells,
    Use(String),
    Choice(Vec<String>),
    List(At),
    Map(At),
    Record(Vec<Slot>),
    OneOf(Vec<Arm>),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub id: String,
    /// The meaning of a name can change; then its `rev` does, and so does the name of the form.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub rev: u32,
    /// The member `fields`, if there is one, holds addresses; whoever moves a field rewrites them.
    pub args: Value,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Slot {
    pub key: String,
    pub shape: At,
    pub absent: Absent,
    pub when: Option<Cond>,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Absent {
    Must,
    /// Always shown, but owed only while this holds; otherwise as `Nothing`.
    MustWhen(Cond),
    Nothing,
    Means(Value),
    /// Only in the image of a plan: nobody was asked, but a kept value may come back here.
    Unasked,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Arm {
    pub tag: String,
    pub of: Option<At>,
}
/// A place: `up` scopes above the scope of the reader, then keys. A scope is the nearest record
/// that is a row, a map value, the content of an alternative, an optional record or the root.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Read {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub up: usize,
    pub path: String,
}
fn one() -> u32 {
    1
}
fn is_one(n: &u32) -> bool {
    *n == 1
}
fn is_zero(n: &usize) -> bool {
    *n == 0
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cond {
    Is(Read, Vec<Value>),
    Matches(Read, String),
    /// The answer against a value, in the order of its place (numbers, days, spans ..).
    Order(Read, Than, Value),
    Given(Read),
    Not(Box<Cond>),
    All(Vec<Cond>),
    Any(Vec<Cond>),
    /// Only in the image of a plan: the condition of the old form that cannot be said any more.
    Lost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Than {
    Gt,
    Gte,
    Lt,
    Lte,
}
impl Than {
    pub fn holds(self, o: std::cmp::Ordering) -> bool {
        match self {
            Than::Gt => o.is_gt(),
            Than::Gte => o.is_ge(),
            Than::Lt => o.is_lt(),
            Than::Lte => o.is_le(),
        }
    }
}
impl Shape {
    /// Every shape below this one. No wildcard: a new shape that holds others and is forgotten here
    /// is E0004, and sealing, `holds` and the lints all ask here.
    pub fn kids(&self) -> Vec<At> {
        match self {
            Shape::List(i) | Shape::Map(i) => vec![*i],
            Shape::Record(a) => a.iter().map(|a| a.shape).collect(),
            Shape::OneOf(a) => a.iter().filter_map(|a| a.of).collect(),
            Shape::Text
            | Shape::Int
            | Shape::Number
            | Shape::Bool
            | Shape::Open
            | Shape::Secret
            | Shape::Cells
            | Shape::Use(_)
            | Shape::Choice(_) => vec![],
        }
    }
    /// Is a value of this shape a secret by itself? No wildcard either.
    pub fn is_secret(&self) -> bool {
        match self {
            Shape::Secret => true,
            Shape::Text
            | Shape::Int
            | Shape::Number
            | Shape::Bool
            | Shape::Open
            | Shape::Cells
            | Shape::Use(_)
            | Shape::Choice(_)
            | Shape::List(_)
            | Shape::Map(_)
            | Shape::Record(_)
            | Shape::OneOf(_) => false,
        }
    }
}
impl Absent {
    /// The code may get nothing here.
    pub fn silent(&self) -> bool {
        matches!(self, Absent::Nothing | Absent::MustWhen(_))
    }
}
impl Slot {
    /// The condition of the place and the condition of the duty to answer.
    pub fn conds(&self) -> impl Iterator<Item = &Cond> {
        let must = match &self.absent {
            Absent::MustWhen(c) => Some(c),
            _ => None,
        };
        self.when.iter().chain(must)
    }
}
impl Cond {
    pub fn reads<'a>(&'a self, out: &mut Vec<&'a Read>) {
        match self {
            Cond::Is(r, _) | Cond::Matches(r, _) | Cond::Order(r, ..) | Cond::Given(r) => {
                out.push(r)
            },
            Cond::Not(c) => c.reads(out),
            Cond::All(cs) | Cond::Any(cs) => cs.iter().for_each(|c| c.reads(out)),
            Cond::Lost => {}
        }
    }
}

/// One place of a scope. A group is only layout: it is always there, `{}` when nobody wrote it.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    pub ask: &'a Slot,
    pub group: bool,
}

impl Node {
    pub fn new(shape: Shape) -> Node {
        Node {
            outside: if shape.is_secret() {
                Outside::Nothing
            } else {
                Outside::Anything
            },
            shape,
            checks: vec![],
            rest: false,
            empty: false,
        }
    }
}
impl Check {
    pub fn new(id: &str, args: Value) -> Check {
        Check {
            id: id.into(),
            rev: 1,
            args,
        }
    }
}

impl Form {
    pub fn node(&self, at: At) -> &Node {
        &self.nodes[at]
    }
    pub fn is_group(&self, ask: &Slot) -> bool {
        ask.absent == Absent::Must
            && !self.nodes[ask.shape].rest
            && ask.when.is_none()
            && self.nodes[ask.shape].checks.is_empty()
            && matches!(self.nodes[ask.shape].shape, Shape::Record(_))
    }
    /// All places of the scope at `at`, a parent before its children.
    pub fn places(&self, at: At) -> Vec<(String, Place<'_>)> {
        fn go<'a>(f: &'a Form, at: At, pre: &str, out: &mut Vec<(String, Place<'a>)>) {
            if let Shape::Record(asks) = &f.nodes[at].shape {
                for ask in asks {
                    let (path, group) = (format!("{pre}/{}", ask.key), f.is_group(ask));
                    out.push((path.clone(), Place { ask, group }));
                    if group {
                        go(f, ask.shape, &path, out)
                    }
                }
            }
        }
        let mut out = vec![];
        go(self, at, "", &mut out);
        out
    }

    // ---- the document ----
    pub fn to_json(&self) -> Value {
        let mut v = self.print(0, &mut vec![]);
        if self.era > 0 {
            v["era"] = json!(self.era)
        }
        v
    }
    pub(crate) fn print(&self, at: At, stack: &mut Vec<At>) -> Value {
        if let Some(n) = stack.iter().rev().position(|s| *s == at) {
            return json!({"up": n + 1});
        }
        let inherited = stack
            .last()
            .map_or(Outside::Anything, |p| self.nodes[*p].outside);
        stack.push(at);
        let node = &self.nodes[at];
        let mut o = Map::new();
        let mut put = |k: &str, v: Value| {
            o.insert(k.into(), v);
        };
        match &node.shape {
            Shape::Use(of) => put("use", json!(of)),
            Shape::Choice(c) => put("choice", json!(c)),
            Shape::List(i) => put("list", self.print(*i, stack)),
            Shape::Map(i) => put("map", self.print(*i, stack)),
            Shape::Record(asks) => {
                let asks = asks.iter().map(|a| {
                    let mut o = Map::new();
                    o.insert("key".into(), json!(a.key));
                    o.insert("shape".into(), self.print(a.shape, stack));
                    match &a.absent {
                        Absent::Must | Absent::Unasked => {}
                        Absent::MustWhen(c) => {
                            drop(o.insert("absent".into(), json!({"must_when": c})))
                        }
                        Absent::Nothing => drop(o.insert("absent".into(), json!("nothing"))),
                        Absent::Means(v) => drop(o.insert("absent".into(), json!({"means": v}))),
                    }
                    if let Some(c) = &a.when {
                        o.insert("when".into(), json!(c));
                    }
                    Value::Object(o)
                });
                put("record", asks.collect())
            }
            Shape::OneOf(arms) => {
                let arms = arms.iter().map(|a| match a.of {
                    Some(of) => json!({"tag": a.tag, "of": self.print(of, stack)}),
                    None => json!({"tag": a.tag}),
                });
                put("one_of", arms.collect())
            }
            plain => put("is", json!(plain_name(plain))),
        }
        if !node.checks.is_empty() {
            put("checks", json!(node.checks))
        }
        if node.outside > inherited && !node.shape.is_secret() {
            let word = match node.outside {
                Outside::Nothing => "by_hand",
                _ => "fixed",
            };
            put(word, json!(true))
        }
        if node.empty {
            put("empty", json!(true))
        }
        if node.rest {
            put("rest", json!(true))
        }
        stack.pop();
        Value::Object(o)
    }
    pub fn from_json(v: &Value) -> Result<Form, String> {
        let mut form = Form::default();
        form.parse(v, &mut vec![])?;
        form.era = v["era"].as_u64().unwrap_or(0) as u32;
        Ok(form)
    }
    fn parse(&mut self, v: &Value, stack: &mut Vec<At>) -> Result<At, String> {
        let bad = |why: &str| format!("not a form: {why}");
        if stack.len() > 64 {
            return Err(bad("too deep"));
        }
        let o = v.as_object().ok_or_else(|| bad("a shape is an object"))?;
        if let Some(n) = o.get("up").and_then(Value::as_u64) {
            let n = n as usize;
            let here = stack.last().map(|p| self.nodes[*p].outside);
            if (1..=stack.len()).contains(&n)
                && Some(self.nodes[stack[stack.len() - n]].outside) != here
            {
                return Err(bad("a recursion leads out of a `fixed` place"));
            }
            return (1..=stack.len())
                .contains(&n)
                .then(|| stack[stack.len() - n])
                .ok_or_else(|| bad("`up` leads out"));
        }
        let at = self.nodes.len();
        let word = |k: &str| match o.get(k) {
            None => Ok(false),
            Some(Value::Bool(true)) => Ok(true),
            Some(_) => Err(bad(&format!("`{k}` is true or not there"))),
        };
        let own = match (word("by_hand")?, word("fixed")?) {
            (true, _) => Outside::Nothing,
            (_, true) => Outside::Data,
            _ => Outside::Anything,
        };
        let outside = own.max(
            stack
                .last()
                .map_or(Outside::Anything, |p| self.nodes[*p].outside),
        );
        let (empty, rest) = (word("empty")?, word("rest")?);
        self.nodes.push(Node {
            outside,
            ..Node::new(Shape::Open)
        });
        stack.push(at);
        let text = |v: &Value| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad("expected a text"))
        };
        let list = |v: &Value| v.as_array().cloned().ok_or_else(|| bad("expected a list"));
        // A setting that nobody reads is a mistake, not a comment.
        let only = |o: &Map<String, Value>, known: &[&str]| match o
            .keys()
            .find(|k| !known.contains(&k.as_str()))
        {
            Some(k) => Err(bad(&format!("nobody reads `{k}` here"))),
            None => Ok(()),
        };
        let mut words = o.keys().filter(|k| {
            !["checks", "fixed", "by_hand", "empty", "rest"].contains(&k.as_str()) && !(*k == "era" && at == 0)
        });
        let word = words.next().ok_or_else(|| bad("empty"))?;
        if let Some(more) = words.next() {
            return Err(bad(&format!("`{word}` and `{more}` in one shape")));
        }
        let body = &o[word];
        let shape = match word.as_str() {
            "is" => match body.as_str() {
                Some("text") => Shape::Text,
                Some("int") => Shape::Int,
                Some("number") => Shape::Number,
                Some("bool") => Shape::Bool,
                Some("open") => Shape::Open,
                Some("secret") => Shape::Secret,
                Some("cells") => Shape::Cells,
                // A newer language: refused as a whole, never read as something else.
                other => return Err(bad(&format!("unknown shape {other:?}"))),
            },
            "use" => Shape::Use(text(body)?),
            "choice" => Shape::Choice(list(body)?.iter().map(text).collect::<Result<_, _>>()?),
            "list" => Shape::List(self.parse(body, stack)?),
            "map" => Shape::Map(self.parse(body, stack)?),
            "record" => {
                let mut asks = vec![];
                for a in list(body)? {
                    only(
                        a.as_object()
                            .ok_or_else(|| bad("a question is an object"))?,
                        &["key", "shape", "absent", "when"],
                    )?;
                    let absent = match &a["absent"] {
                        Value::Null => Absent::Must,
                        Value::String(s) if s == "nothing" => Absent::Nothing,
                        m if m.get("must_when").is_some() => Absent::MustWhen(
                            serde_json::from_value(m["must_when"].clone())
                                .map_err(|e| bad(&e.to_string()))?,
                        ),
                        m => Absent::Means(m.get("means").cloned().ok_or_else(|| bad("absent"))?),
                    };
                    let when = match a.get("when") {
                        Some(c) => Some(
                            serde_json::from_value(c.clone()).map_err(|e| bad(&e.to_string()))?,
                        ),
                        None => None,
                    };
                    let shape = self.parse(&a["shape"], stack)?;
                    asks.push(Slot {
                        key: text(&a["key"])?,
                        shape,
                        absent,
                        when,
                    })
                }
                Shape::Record(asks)
            }
            "one_of" => {
                let mut arms = vec![];
                for a in list(body)? {
                    only(
                        a.as_object()
                            .ok_or_else(|| bad("an alternative is an object"))?,
                        &["tag", "of"],
                    )?;
                    let of = a.get("of").map(|of| self.parse(of, stack)).transpose()?;
                    arms.push(Arm {
                        tag: text(&a["tag"])?,
                        of,
                    })
                }
                Shape::OneOf(arms)
            }
            other => return Err(bad(&format!("unknown word `{other}`"))),
        };
        let checks = o.get("checks").cloned().unwrap_or(json!([]));
        let outside = if shape.is_secret() {
            Outside::Nothing
        } else {
            outside
        };
        if empty && !matches!(shape, Shape::Text | Shape::Secret) {
            return Err(bad("`empty` stands on a text or a secret"));
        }
        if rest && !matches!(shape, Shape::Record(_)) {
            return Err(bad("`rest` stands on a record"));
        }
        let checks = serde_json::from_value(checks).map_err(|e| bad(&e.to_string()))?;
        self.nodes[at] = Node {
            shape,
            checks,
            outside,
            empty,
            rest,
        };
        stack.pop();
        Ok(at)
    }
    /// FNV-1a, 128 bits, over canonical JSON. A stand-in for BLAKE3 over `canonical_json_v1`.
    pub fn id(&self) -> FormId {
        let mut h = 0x6c62272e07bb014262b821756295c58du128;
        for b in self.to_json().to_string().bytes() {
            h = (h ^ b as u128).wrapping_mul(0x0000000001000000000000000000013B)
        }
        format!("f:{:016x}", (h >> 64) as u64 ^ h as u64)
    }
    /// The names a reader must know to check this form.
    pub fn needs(&self) -> BTreeSet<&str> {
        self.nodes
            .iter()
            .flat_map(|n| &n.checks)
            .map(|c| c.id.as_str())
            .collect()
    }

    /// Every node once with its first address: `/key`, `/*` for a row or a map value, `/tag`.
    pub fn addresses(&self) -> BTreeMap<String, At> {
        fn go(
            f: &Form,
            at: At,
            path: String,
            seen: &mut BTreeSet<At>,
            o: &mut BTreeMap<String, At>,
        ) {
            o.insert(path.clone(), at);
            if !seen.insert(at) {
                return;
            }
            match &f.nodes[at].shape {
                Shape::List(i) | Shape::Map(i) => go(f, *i, format!("{path}/*"), seen, o),
                Shape::Record(asks) => asks
                    .iter()
                    .for_each(|a| go(f, a.shape, format!("{path}/{}", a.key), seen, o)),
                Shape::OneOf(arms) => {
                    for a in arms {
                        if let Some(of) = a.of {
                            go(f, of, format!("{path}/{}", a.tag), seen, o)
                        }
                    }
                }
                _ => {}
            }
        }
        let mut out = BTreeMap::new();
        go(self, 0, String::new(), &mut BTreeSet::new(), &mut out);
        out
    }

    /// Every mistake of the form at once. The builder ends here; the derive in `Edition::admit`.
    pub fn freeze(self, kinds: &Kinds) -> Result<Form, Vec<Fault>> {
        let form = self
            .sorted()
            .map_err(|e| vec![Fault::new("form", json!(e))])?;
        let faults = crate::lint::lint(&form, kinds);
        if faults.is_empty() {
            Ok(form)
        } else {
            Err(faults)
        }
    }
    /// Order carries no meaning, so it is not in the name.
    pub(crate) fn sorted(mut self) -> Result<Form, String> {
        for n in &mut self.nodes {
            n.checks
                .sort_by(|a, b| (&a.id, a.args.to_string()).cmp(&(&b.id, b.args.to_string())));
            match &mut n.shape {
                Shape::Record(a) => a.sort_by(|a, b| a.key.cmp(&b.key)),
                Shape::OneOf(a) => a.sort_by(|a, b| a.tag.cmp(&b.tag)),
                Shape::Choice(c) => c.sort(),
                _ => {}
            }
        }
        Form::from_json(&self.to_json())
    }
}
pub(crate) fn plain_name(s: &Shape) -> &'static str {
    match s {
        Shape::Text => "text",
        Shape::Int => "int",
        Shape::Number => "number",
        Shape::Bool => "bool",
        Shape::Open => "open",
        Shape::Secret => "secret",
        Shape::Cells => "cells",
        Shape::Use(_) => "use",
        Shape::Choice(_) => "choice",
        Shape::List(_) => "list",
        Shape::Map(_) => "map",
        Shape::Record(_) => "record",
        Shape::OneOf(_) => "one_of",
    }
}

// ---- a form without a Rust type (T13) ----
/// Builds the same document as the derive.
#[derive(Default)]
pub struct Draft {
    form: Form,
    asks: Vec<Slot>,
}
impl Draft {
    pub fn new() -> Draft {
        Draft {
            form: Form {
                nodes: vec![Node::new(Shape::Record(vec![]))],
                era: 0,
            },
            asks: vec![],
        }
    }
    pub fn ask(self, key: &str, shape: Shape, absent: Absent) -> Draft {
        self.ask_if(key, shape, absent, None, vec![])
    }
    pub fn ask_if(
        mut self,
        key: &str,
        shape: Shape,
        absent: Absent,
        when: Option<Cond>,
        checks: Vec<Check>,
    ) -> Draft {
        let at = self.form.nodes.len();
        self.form.nodes.push(Node {
            checks,
            ..Node::new(shape)
        });
        self.asks.push(Slot {
            key: key.into(),
            shape: at,
            absent,
            when,
        });
        self
    }
    /// `""` is an answer to the last question.
    pub fn empty(mut self) -> Draft {
        if let Some(n) = self.form.nodes.last_mut() {
            n.empty = true
        }
        self
    }
    /// A rule between the questions so far.
    pub fn rule(mut self, c: Check) -> Draft {
        self.form.nodes[0].checks.push(c);
        self
    }
    pub fn freeze(mut self, kinds: &Kinds) -> Result<Form, Vec<Fault>> {
        self.form.nodes[0].shape = Shape::Record(self.asks);
        self.form.freeze(kinds)
    }
}

/// What an expression finds under an address of an output (T14).
#[derive(Debug, PartialEq)]
pub enum Reach<'a> {
    Known(&'a Node),
    /// It lies in an open part: nobody can say before the run.
    Open,
    /// It is not there and cannot be; the nearest name, if there is one.
    Nothing(Option<&'a str>),
}
impl Form {
    /// `/body/id`; a row is any number, the content of an alternative is `value`.
    pub fn reach(&self, path: &str) -> Reach<'_> {
        let mut at = 0;
        for key in path.split('/').skip(1) {
            let n = &self.nodes[at];
            at = match &n.shape {
                Shape::Open => return Reach::Open,
                Shape::List(i) if crate::tree::row(key).is_some() => *i,
                Shape::Map(i) => *i,
                Shape::Record(asks) => match asks.iter().find(|a| a.key == crate::tree::unesc(key))
                {
                    Some(a) => a.shape,
                    None if n.rest => return Reach::Open,
                    None => {
                        let near = asks
                            .iter()
                            .map(|a| a.key.as_str())
                            .min_by_key(|k| crate::check::distance(k, key));
                        return Reach::Nothing(
                            near.filter(|k| crate::check::distance(k, key) <= 2),
                        );
                    }
                },
                // Which alternative it is, is not known here.
                Shape::OneOf(_) => return Reach::Open,
                _ => return Reach::Nothing(None),
            }
        }
        Reach::Known(&self.nodes[at])
    }
}
impl Form {
    pub fn root_keys(&self) -> Vec<&str> {
        match &self.nodes[0].shape {
            Shape::Record(a) => a.iter().map(|a| a.key.as_str()).collect(),
            _ => vec![],
        }
    }
}
