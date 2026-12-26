//! Checks by name. The core's own ones and a stranger's ones are the same thing.
use crate::form::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    pub code: String,
    pub params: Value,
}
impl Fault {
    pub fn new(code: &str, params: Value) -> Fault {
        Fault {
            code: code.into(),
            params,
        }
    }
}
#[derive(Clone, Debug, PartialEq)]
pub enum Fit {
    Fits,
    /// Something that was right is wrong now. An example, if the kind can name one.
    Narrower(Option<Value>),
    /// "Cannot say" is never "fits".
    CannotSay,
}
pub enum Say {
    Exact(Value),
    Looser(Value, &'static str),
}
/// A place in an order, exact: whole part and 38 digits after the point. Ranks of two units (`of`)
/// are never compared.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rank {
    pub of: &'static str,
    pub key: (i128, u128),
}
/// Where a check wants to stand; `fields`: what its `args.fields` are.
pub struct On<'a> {
    pub shape: &'a Shape,
    /// For every field its shape and the unit of its order, if it has one.
    pub fields: Vec<(&'a Shape, Option<&'static str>)>,
}
/// Why a check did not say yes (the three answers are from B, "Shapes and words").
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    Wrong(Fault),
    /// Right as far as anybody can see here; it is judged again when the thing itself is there.
    Perhaps(Fault),
    /// An answer that is not known yet can still change the verdict.
    Waits,
    /// It read a field that its own arguments do not name. Then nobody knows what it depends on.
    Unnamed(String),
}
impl From<Fault> for Stop {
    fn from(f: Fault) -> Stop {
        Stop::Wrong(f)
    }
}
/// One answer that a rule between fields sees.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// `null` when there is no answer. A secret and a component are `"given"`.
    pub value: Value,
    pub rank: Option<Rank>,
    /// Somebody said something: not nothing, not `""`, not `[]`, not what silence means anyway.
    pub given: bool,
}
/// What a check sees. Touching an unknown answer stops it with `?`, so it waits only if it needs it.
#[derive(Clone, Debug)]
pub struct Sees<'a> {
    names: Vec<&'a str>,
    eye: Eye,
}
/// What is known of one named field.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Part {
    Known(Field),
    /// Something is said there, and a part of it is not known yet (`set` with an expression in it).
    Given,
    Open,
}
#[derive(Clone, Debug)]
pub(crate) enum Eye {
    One(Option<Value>),
    Fields(Vec<Part>),
    Rows(Vec<Vec<Part>>),
}
/// The fields that the arguments of a check name.
pub(crate) fn names(args: &Value) -> Vec<&str> {
    let all = args["fields"].as_array().into_iter().flatten();
    all.filter_map(Value::as_str).collect()
}
impl<'a> Sees<'a> {
    pub(crate) fn new(args: &'a Value, eye: Eye) -> Sees<'a> {
        Sees {
            names: names(args),
            eye,
        }
    }
    /// A sample as the check would see it; for a rule between fields one value per name.
    pub fn sample(args: &'a Value, v: &Value) -> Sees<'a> {
        let one = |v: &Value| {
            Part::Known(Field {
                value: v.clone(),
                rank: number(v),
                given: says_something(v),
            })
        };
        let row = |v: &Value| v.as_array().map(|a| a.iter().map(one).collect());
        let eye = match (args.get("fields"), v.as_array()) {
            (Some(_), Some(a)) if !a.is_empty() && a.iter().all(Value::is_array) => {
                Eye::Rows(a.iter().filter_map(row).collect())
            }
            (Some(_), Some(_)) => Eye::Fields(row(v).unwrap_or_default()),
            _ => Eye::One(Some(v.clone())),
        };
        Sees::new(args, eye)
    }
    /// The value at which the check stands.
    pub fn value(&self) -> Result<&Value, Stop> {
        match &self.eye {
            Eye::One(v) => v.as_ref().ok_or(Stop::Waits),
            _ => Err(Stop::Unnamed("the whole record".into())),
        }
    }
    pub fn names(&self) -> &[&'a str] {
        &self.names
    }
    fn part(&self, name: &str) -> Result<&Part, Stop> {
        let none = || Stop::Unnamed(name.to_owned());
        let i = self.names.iter().position(|n| *n == name).ok_or_else(none)?;
        match &self.eye {
            Eye::Fields(f) => f.get(i).ok_or_else(none),
            _ => Err(none()),
        }
    }
    pub fn field(&self, name: &str) -> Result<&Field, Stop> {
        match self.part(name)? {
            Part::Known(f) => Ok(f),
            Part::Given | Part::Open => Err(Stop::Waits),
        }
    }
    /// Whether somebody said something there; known earlier than what he said.
    pub fn given(&self, name: &str) -> Result<bool, Stop> {
        match self.part(name)? {
            Part::Known(f) => Ok(f.given),
            Part::Given => Ok(true),
            Part::Open => Err(Stop::Waits),
        }
    }
    /// All named fields in their order.
    pub fn all(&self) -> Vec<Result<&Field, Stop>> {
        self.names.iter().map(|n| self.field(n)).collect()
    }
    pub fn rows(&self) -> Result<Vec<Sees<'a>>, Stop> {
        let Eye::Rows(rows) = &self.eye else {
            return Err(Stop::Unnamed("the rows".into()));
        };
        let one = |r: &Vec<Part>| Sees {
            names: self.names.clone(),
            eye: Eye::Fields(r.clone()),
        };
        Ok(rows.iter().map(one).collect())
    }
}
/// `""` and `[]` are what an untouched box sends.
pub(crate) fn says_something(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}
/// Yes, no, or `None`: it waits (or breaks its word).
pub(crate) fn verdict(kind: &dyn Kind, args: &Value, look: &Sees<'_>) -> Option<bool> {
    match kind.check(args, look) {
        Ok(()) | Err(Stop::Perhaps(_)) => Some(true),
        Err(Stop::Wrong(_)) => Some(false),
        Err(Stop::Waits | Stop::Unnamed(_)) => None,
    }
}
pub(crate) fn says_yes(kind: &dyn Kind, args: &Value, v: &Value) -> bool {
    verdict(kind, args, &Sees::sample(args, v)) == Some(true)
}
/// Does a kind keep its word about the three answers? It names what it reads, it does not wait when
/// everything is known, and it never decides what an open answer can still turn around.
pub fn honest(kind: &dyn Kind, args: &Value) -> Result<(), String> {
    let samples: Vec<Sees<'_>> = kind.samples().iter().map(|v| Sees::sample(args, v)).collect();
    for l in &samples {
        match kind.check(args, l) {
            Err(Stop::Unnamed(f)) => return Err(format!("reads `{f}`, which it does not name")),
            Err(Stop::Waits) => return Err("waits although everything is known".into()),
            _ => {}
        }
    }
    let known: Vec<&Vec<Part>> = samples
        .iter()
        .filter_map(|l| match &l.eye {
            Eye::Fields(f) if f.len() == l.names.len() && f.len() <= 3 => Some(f),
            _ => None,
        })
        .collect();
    let width = known.first().map_or(0, |k| k.len());
    let mut all: Vec<Vec<Part>> = vec![vec![]];
    for i in 0..width {
        let column: Vec<_> = known.iter().map(|k| k[i].clone()).collect();
        all = all
            .iter()
            .flat_map(|h| column.iter().map(move |c| [h.clone(), vec![c.clone()]].concat()))
            .take(200)
            .collect();
    }
    let say = |f: &[Part]| verdict(kind, args, &Sees::new(args, Eye::Fields(f.to_vec())));
    for (mask, one) in (1..1usize << width).flat_map(|m| all.iter().map(move |a| (m, a))) {
        let open = |i: usize| mask >> i & 1 == 1;
        let half: Vec<_> = (0..width)
            .map(|i| if open(i) { Part::Open } else { one[i].clone() })
            .collect();
        let Some(early) = say(&half) else { continue };
        let same = |o: &&Vec<Part>| (0..width).all(|i| open(i) || o[i] == one[i]);
        if all.iter().filter(same).any(|o| say(o) != Some(early)) {
            return Err("decides before the answers that can change it are known".into());
        }
    }
    Ok(())
}
/// No method has a body here: a new kind answers every reader, or rustc lists what is missing.
pub trait Kind: Send + Sync {
    /// A stranger's id has a dot (`acme.iban`); the ids without one are the core's.
    fn id(&self) -> &'static str;
    /// Another meaning under the same id is another revision. The sealed samples find out who
    /// forgets it.
    fn rev(&self) -> u32;
    /// May it stand here, with these arguments? `freeze` asks, so nobody asks the answers later.
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String>;
    /// Yes, no, or `Waits`. It sees the value, or the fields that `args.fields` names and no other.
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop>;
    /// Is everything that `old` accepts accepted by `new`? Both of this revision.
    fn compare(&self, old: &Value, new: &Value) -> Fit;
    fn json_schema(&self, args: &Value) -> Say;
    /// The place of a right value in an order, for `ordered`.
    fn rank(&self, value: &Value) -> Option<Rank>;
    /// Values for the law test, right and wrong ones. They are sealed with every edition.
    fn samples(&self) -> Vec<Value>;
}
/// Only the arguments that somebody reads.
pub fn only(args: &Value, known: &[&str]) -> Result<(), String> {
    let o = args.as_object().ok_or("arguments are an object")?;
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!("nobody reads `{k}`")),
        None => Ok(()),
    }
}
/// `only`, and one of these shapes.
pub fn stands(args: &Value, known: &[&str], on: &On<'_>, shapes: &[&str]) -> Result<(), String> {
    only(args, known)?;
    let is = plain_name(on.shape);
    if shapes.contains(&is) {
        Ok(())
    } else {
        Err(format!("stands on {}, not on {is}", shapes.join(" or ")))
    }
}
/// What the installation knows: the kinds, and the forms that came at run time (S9).
#[derive(Default)]
pub struct Kinds {
    all: BTreeMap<(&'static str, u32), Box<dyn Kind>>,
    faults: Vec<Fault>,
    seen: BTreeMap<FormId, Form>,
}
impl Kinds {
    pub fn core() -> Kinds {
        Kinds::default()
            .own(Range)
            .own(Length)
            .own(Pattern)
            .own(UniqueBy)
            .own(Ordered)
            .own(Count("exactly_one", 1, 1))
            .own(Count("at_least_one", 1, usize::MAX))
            .own(Count("at_most_one", 0, 1))
            .own(GivenFor)
            .own(crate::words::Format)
            .own(crate::words::MaxBytes)
            .own(crate::duration::DurationKind)
            .own(crate::time::DateKind)
            .own(crate::time::InstantKind)
            .own(crate::decimal::DecimalKind)
            .own(crate::decimal::Between)
            .own(crate::file::FileKind)
    }
    fn own(mut self, k: impl Kind + 'static) -> Kinds {
        self.all.insert((k.id(), k.rev()), Box::new(k));
        self
    }
    /// A name belongs to the first who took it. The second one is a fault that `admit` tells.
    pub fn with(mut self, k: impl Kind + 'static) -> Kinds {
        let (id, key) = (k.id(), (k.id(), k.rev()));
        if !id.contains('.') {
            self.faults
                .push(Fault::new("the_name_is_the_core's", json!({"id": id})))
        } else if self.all.contains_key(&key) {
            self.faults.push(Fault::new(
                "the_name_is_taken",
                json!({"id": id, "rev": key.1}),
            ))
        } else {
            self.all.insert(key, Box::new(k));
        }
        self
    }
    pub fn faults(&self) -> &[Fault] {
        &self.faults
    }
    /// The newest revision, for tests.
    pub fn get(&self, id: &str) -> Option<&dyn Kind> {
        self.all
            .iter()
            .rfind(|((k, _), _)| *k == id)
            .map(|(_, k)| &**k)
    }
    pub fn of(&self, c: &Check) -> Option<&dyn Kind> {
        self.all
            .iter()
            .find(|((k, r), _)| *k == c.id && *r == c.rev)
            .map(|(_, k)| &**k)
    }
    /// A shape from outside (the columns of a table) becomes known. It is judged like every form.
    pub fn see(&mut self, form: Form) -> Result<FormId, Vec<Fault>> {
        let form = form.freeze(self)?;
        let strange = |s: &Shape| matches!(s, Shape::Secret | Shape::Use(_) | Shape::Cells);
        if !matches!(form.node(0).shape, Shape::Record(_)) || crate::plan::holds(&form, 0, &strange)
        {
            return Err(vec![Fault::new("not_a_shape_of_cells", json!(null))]);
        }
        let id = form.id();
        self.seen.insert(id.clone(), form);
        Ok(id)
    }
    pub fn seen(&self, id: &str) -> Option<&Form> {
        self.seen.get(id)
    }
    /// The unit in which the values of a place are ordered.
    pub fn unit(&self, form: &Form, at: At) -> Option<&'static str> {
        let n = form.node(at);
        if matches!(n.shape, Shape::Int | Shape::Number) {
            return Some("number");
        }
        n.checks.iter().find_map(|c| {
            let k = self.of(c)?;
            k.samples()
                .iter()
                .filter(|s| says_yes(k, &c.args, s))
                .find_map(|s| Some(k.rank(s)?.of))
        })
    }
    pub fn rank(&self, form: &Form, at: At, v: &Value) -> Option<Rank> {
        let n = form.node(at);
        match n.shape {
            Shape::Int | Shape::Number => number(v),
            _ => n.checks.iter().find_map(|c| self.of(c)?.rank(v)),
        }
    }
    /// The law of a kind, for its own tests: `compare` says `Fits` only if every sample that `old`
    /// accepts is accepted by `new`. Returns the first liar.
    pub fn law(kind: &dyn Kind, args: &[Value]) -> Result<usize, String> {
        let mut n = 0;
        for (old, new) in args.iter().flat_map(|o| args.iter().map(move |n| (o, n))) {
            for v in kind.samples() {
                n += 1;
                let ok = |a: &Value| says_yes(kind, a, &v);
                if ok(old) && !ok(new) && kind.compare(old, new) == Fit::Fits {
                    return Err(format!("{}: {old} fits {new}, but not for {v}", kind.id()));
                }
            }
        }
        Ok(n)
    }
}
/// What a check said about its samples when the edition was sealed. Content names what is in the
/// document; this names what is in the code, as far as samples can.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Witness {
    pub id: String,
    pub rev: u32,
    pub args: Value,
    pub yes: Vec<Value>,
    pub no: Vec<Value>,
}
impl Kinds {
    pub fn witnesses(&self, form: &Form) -> Vec<Witness> {
        let mut out: Vec<Witness> = vec![];
        for c in form.nodes.iter().flat_map(|n| &n.checks) {
            let Some(k) = self.of(c).filter(|_| c.id.contains('.')) else {
                continue;
            };
            if out
                .iter()
                .any(|w| (&w.id, w.rev, &w.args) == (&c.id, c.rev, &c.args))
            {
                continue;
            }
            let ok = |v: &Value| says_yes(k, &c.args, v);
            let (yes, no) = k.samples().into_iter().partition(ok);
            out.push(Witness {
                id: c.id.clone(),
                rev: c.rev,
                args: c.args.clone(),
                yes,
                no,
            })
        }
        out
    }
    /// The first sample that is judged otherwise today, under the same id and revision.
    pub fn broken_word(&self, w: &Witness) -> Option<Value> {
        let k = self.of(&Check {
            id: w.id.clone(),
            rev: w.rev,
            args: w.args.clone(),
        })?;
        let ok = |v: &&Value| says_yes(k, &w.args, v);
        w.yes
            .iter()
            .find(|v| !ok(v))
            .or(w.no.iter().find(ok))
            .cloned()
    }
}

/// The digits of a number, exact. `None`: not a number, or more than 38 digits on one side.
pub fn number(v: &Value) -> Option<Rank> {
    let text = v.as_number()?.to_string();
    let (digits, exp) = match text.split_once(['e', 'E']) {
        Some((d, e)) => (d, e.parse::<i32>().ok()?),
        None => (text.as_str(), 0),
    };
    let key = if exp == 0 {
        digits_key(digits)?
    } else {
        let neg = digits.starts_with('-');
        let d = digits.trim_start_matches('-');
        let (a, b) = d.split_once('.').unwrap_or((d, ""));
        let (all, point) = (format!("{a}{b}"), a.len() as i32 + exp);
        if !(-37..=38).contains(&point) {
            return None;
        }
        let all = if point < 0 {
            format!("{}{all}", "0".repeat(point.unsigned_abs() as usize))
        } else {
            all
        };
        let point = point.max(0) as usize;
        let all = format!("{all:0<point$}");
        let (a, b) = all.split_at(point);
        digits_key(&format!(
            "{}{}.{}",
            if neg { "-" } else { "" },
            if a.is_empty() { "0" } else { a },
            if b.is_empty() { "0" } else { b }
        ))?
    };
    Some(Rank { of: "number", key })
}
/// `-12.50` -> (-13, .5): the order of the pairs is the order of the numbers.
pub fn digits_key(s: &str) -> Option<(i128, u128)> {
    let (neg, s) = s.strip_prefix('-').map_or((false, s), |s| (true, s));
    let (a, b) = s.split_once('.').unwrap_or((s, "0"));
    let plain = |s: &str| !s.is_empty() && s.len() <= 38 && s.bytes().all(|b| b.is_ascii_digit());
    let b = b.trim_end_matches('0');
    if !plain(a) || !(b.is_empty() || plain(b)) {
        return None;
    }
    let (a, b): (i128, u128) = (a.parse().ok()?, format!("{b:0<38}").parse().ok()?);
    Some(match (neg, b) {
        (false, _) => (a, b),
        (true, 0) => (-a, 0),
        (true, _) => (-a - 1, 10u128.pow(38) - b),
    })
}
/// The same answer? `5` and `5.0` are.
pub fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(_), Value::Number(_)) => match (number(a), number(b)) {
            (Some(a), Some(b)) => a == b,
            _ => a.as_f64() == b.as_f64(),
        },
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_value(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, a)| b.get(k).is_some_and(|b| same_value(a, b)))
        }
        _ => a == b,
    }
}
/// -1 below, 0 inside, 1 above; exact where both sides are.
fn less(a: &Value, b: &Value) -> bool {
    match (number(a), number(b)) {
        (Some(a), Some(b)) => a.key < b.key,
        _ => a.as_f64() < b.as_f64(),
    }
}
/// `[old] ⊆ [new]` for `min`/`max`; the witness is the end that fell out.
fn inside(old: &Value, new: &Value) -> Fit {
    for (k, out) in [
        ("max", less as fn(&Value, &Value) -> bool),
        ("min", |a, b| less(b, a)),
    ] {
        let Some(new) = new.get(k) else { continue };
        match old.get(k) {
            Some(old) if !out(new, old) => {}
            other => return Fit::Narrower(other.cloned()),
        }
    }
    Fit::Fits
}
fn within(args: &Value, n: &Value, code: &str) -> Result<(), Fault> {
    let low = args.get("min").is_some_and(|m| less(n, m));
    let high = args.get("max").is_some_and(|m| less(m, n));
    if n.is_number() && !low && !high {
        Ok(())
    } else {
        Err(Fault::new(code, args.clone()))
    }
}
fn ends(args: &Value) -> Result<(), String> {
    for k in ["min", "max"] {
        if args.get(k).is_some_and(|v| !v.is_number()) {
            return Err(format!("`{k}` is a number"));
        }
    }
    match (args.get("min"), args.get("max")) {
        (Some(a), Some(b)) if less(b, a) => Err("`min` is above `max`".into()),
        _ => Ok(()),
    }
}
struct Range;
impl Kind for Range {
    fn id(&self) -> &'static str {
        "range"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["min", "max"], on, &["int", "number"])?;
        ends(args)
    }
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        Ok(within(args, look.value()?, "range")?)
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        inside(old, new)
    }
    fn json_schema(&self, a: &Value) -> Say {
        let mut o = json!({});
        for (from, to) in [("min", "minimum"), ("max", "maximum")] {
            if let Some(v) = a.get(from) {
                o[to] = v.clone()
            }
        }
        Say::Exact(o)
    }
    fn rank(&self, v: &Value) -> Option<Rank> {
        number(v)
    }
    fn samples(&self) -> Vec<Value> {
        [-1, 0, 1, 3, 5, 6, 10, 11].map(|n| json!(n)).to_vec()
    }
}
/// Characters of a text, rows of a list.
struct Length;
impl Kind for Length {
    fn id(&self) -> &'static str {
        "length"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["min", "max"], on, &["text", "secret", "list"])?;
        ends(args)
    }
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let v = look.value()?;
        let n = v
            .as_str()
            .map(|s| s.chars().count())
            .or(v.as_array().map(Vec::len))
            .unwrap_or(0);
        Ok(within(args, &json!(n), "length")?)
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        match inside(old, new) {
            Fit::Narrower(_) => Fit::Narrower(None),
            f => f,
        }
    }
    fn json_schema(&self, a: &Value) -> Say {
        let mut o = json!({});
        for (k, to) in [
            ("min", ["minLength", "minItems"]),
            ("max", ["maxLength", "maxItems"]),
        ] {
            if let Some(v) = a.get(k) {
                to.iter().for_each(|t| o[*t] = v.clone())
            }
        }
        Say::Exact(o)
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        vec![
            json!(""),
            json!("a"),
            json!("abc"),
            json!([]),
            json!([1, 2]),
        ]
    }
}
struct Pattern;
impl Kind for Pattern {
    fn id(&self) -> &'static str {
        "pattern"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["re"], on, &["text"])?;
        regex_of(args["re"].as_str().ok_or("`re` is a text")?)
            .map(drop)
            .map_err(|e| e.to_string())
    }
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let hit = match (args["re"].as_str().map(regex_of), look.value()?.as_str()) {
            (Some(Ok(re)), Some(v)) => re.is_match(v),
            _ => false,
        };
        if hit {
            Ok(())
        } else {
            Err(Fault::new("pattern", args.clone()).into())
        }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old == new {
            Fit::Fits
        } else {
            Fit::CannotSay
        }
    }
    fn json_schema(&self, a: &Value) -> Say {
        Say::Exact(json!({"pattern": a["re"]}))
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        ["", "a", "ab", "/x", "o3"].map(|s| json!(s)).to_vec()
    }
}
struct UniqueBy;
impl Kind for UniqueBy {
    fn id(&self) -> &'static str {
        "unique_by"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["fields"], on, &["list"])
    }
    /// Two rows that are known and the same are wrong, whatever the others will be.
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let (mut seen, mut open) = (std::collections::BTreeSet::new(), false);
        for (i, row) in look.rows()?.iter().enumerate() {
            let mut key = String::new();
            let mut whole = true;
            for f in row.all() {
                match f {
                    Ok(f) => key = format!("{key}{}\u{1}", plain(&f.value)),
                    Err(Stop::Waits) => whole = false,
                    Err(e) => return Err(e),
                }
            }
            open |= !whole;
            if whole && !seen.insert(key) {
                let params = json!({"row": i, "fields": args["fields"]});
                return Err(Fault::new("unique", params).into());
            }
        }
        if open { Err(Stop::Waits) } else { Ok(()) }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old == new {
            Fit::Fits
        } else {
            Fit::CannotSay
        }
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(json!({}), "JSON Schema has no `unique by a field`")
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        vec![json!([["a"], ["b"]]), json!([["a"], ["a"]])]
    }
}
/// The values of `fields` do not fall. An unanswered one is passed over.
struct Ordered;
impl Kind for Ordered {
    fn id(&self) -> &'static str {
        "ordered"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["fields"], on, &["record"])?;
        let Some(first) = on.fields.first().and_then(|f| f.1) else {
            return Err("these values have no order".into());
        };
        match on.fields.iter().all(|f| f.1 == Some(first)) {
            true => Ok(()),
            false => Err(format!("one is a {first} and another is not")),
        }
    }
    /// Two known ones that fall are wrong, whatever stands between them.
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let (mut last, mut open): (Option<Rank>, bool) = (None, false);
        for f in look.all() {
            let f = match f {
                Err(Stop::Waits) => {
                    open = true;
                    continue;
                }
                f => f?,
            };
            if f.value.is_null() {
                continue;
            }
            // `freeze` has asked for one unit. A value without a rank is wrong by itself and has said so.
            let Some(r) = f.rank else {
                return Err(Fault::new("has_no_order", args.clone()).into());
            };
            if last.is_some_and(|l| l.of != r.of || l.key > r.key) {
                return Err(Fault::new("ordered", args.clone()).into());
            }
            last = Some(r)
        }
        if open { Err(Stop::Waits) } else { Ok(()) }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old == new {
            Fit::Fits
        } else {
            Fit::CannotSay
        }
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(json!({}), "JSON Schema cannot compare two fields")
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        vec![json!([1, 2]), json!([2, 1]), json!([null, 1])]
    }
}
/// `exactly_one`, `at_least_one`, `at_most_one`: how many of the fields say something.
struct Count(&'static str, usize, usize);
impl Kind for Count {
    fn id(&self) -> &'static str {
        self.0
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["fields"], on, &["record"])
    }
    fn check(&self, args: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let (mut given, mut open) = (0, 0);
        for f in look.names() {
            match look.given(f) {
                Ok(g) => given += g as usize,
                Err(Stop::Waits) => open += 1,
                Err(e) => return Err(e),
            }
        }
        if given > self.2 || given + open < self.1 {
            Err(Fault::new(self.0, args.clone()).into())
        } else if given >= self.1 && given + open <= self.2.max(given) {
            Ok(())
        } else {
            Err(Stop::Waits)
        }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old == new {
            Fit::Fits
        } else {
            Fit::CannotSay
        }
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(json!({}), "how many must be given is said in words only")
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        vec![json!([1, null]), json!([1, 1]), json!([null, null])]
    }
}

/// `given_for(token, url)` (from B): the secret belongs to its neighbours too. It never refuses an
/// answer; the vault reads it (`place`): with another url the token has to be typed again.
struct GivenFor;
pub(crate) const GIVEN_FOR: &str = "given_for";
impl Kind for GivenFor {
    fn id(&self) -> &'static str {
        GIVEN_FOR
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &["fields"], on, &["record"])?;
        match on.fields.split_first() {
            Some((first, more)) if first.0.is_secret() && !more.is_empty() => {
                if more.iter().any(|f| f.0.is_secret()) {
                    return Err("the neighbours of a secret are no secrets".into());
                }
                Ok(())
            }
            _ => Err("the first is a secret, then come its neighbours".into()),
        }
    }
    fn check(&self, _: &Value, _: &Sees<'_>) -> Result<(), Stop> {
        Ok(())
    }
    fn compare(&self, _: &Value, _: &Value) -> Fit {
        Fit::Fits
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Exact(json!({}))
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        vec![]
    }
}
/// The same text for the same answer: `5` and `5.0`.
fn plain(v: &Value) -> String {
    match v {
        Value::Number(_) => number(v).map_or_else(|| v.to_string(), |r| format!("{:?}", r.key)),
        Value::Array(a) => format!("[{}]", a.iter().map(plain).collect::<Vec<_>>().join(",")),
        Value::Object(o) => {
            let all: Vec<_> = o.iter().map(|(k, v)| format!("{k:?}:{}", plain(v))).collect();
            format!("{{{}}}", all.join(","))
        }
        _ => v.to_string(),
    }
}

/// For rustc: `rule(ordered(a, b))` stands on values of one unit (the form is asked again in `freeze`).
#[diagnostic::on_unimplemented(message = "a `{Self}` has no order that a form knows")]
pub trait HasOrder {
    type Unit;
}
macro_rules! order { ($($t:ty: $u:ty),+) => { $(impl HasOrder for $t { type Unit = $u; })+ } }
order!(u8: f64, u16: f64, u32: f64, u64: f64, i8: f64, i16: f64, i32: f64, i64: f64, f64: f64, std::time::Duration: std::time::Duration,
    chrono::NaiveDate: chrono::NaiveDate, chrono::DateTime<chrono::FixedOffset>: chrono::NaiveDateTime, crate::Decimal: crate::Decimal);
impl<T: HasOrder> HasOrder for Option<T> {
    type Unit = T::Unit;
}
#[doc(hidden)]
pub fn one_order<S, A: HasOrder, B: HasOrder<Unit = A::Unit>>(_: fn(&S) -> &A, _: fn(&S) -> &B) {}

/// A pattern may come from a stranger's form: its size has a bound, and it is built once and not in
/// every row.
pub(crate) fn regex_of(re: &str) -> Result<regex::Regex, String> {
    type Known = std::collections::HashMap<String, Result<regex::Regex, String>>;
    thread_local!(static KNOWN: std::cell::RefCell<Known> = Default::default());
    KNOWN.with_borrow_mut(|known| {
        if known.len() > 256 {
            known.clear()
        }
        let new = || {
            regex::RegexBuilder::new(re)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| e.to_string())
        };
        known.entry(re.to_owned()).or_insert_with(new).clone()
    })
}
