//! Stand-in for serde_json: just enough to store records and read them back.
use crate::Fault;
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Json { #[default] Null, Bool(bool), Num(i64), Text(String), List(Vec<Json>), Map(BTreeMap<String, Json>),
    /// The *name* of a secret inside a request (the secret of a webhook). No parser makes one, so no text can pretend to be one; a wire asks `Pass::reveal`.
    Hidden(String),
    /// A secret on its way inside one process (a refresh token). It prints as dots, and the ledger refuses a request that has one.
    Clear(Quiet) }
/// A text that nobody can print by accident.
#[derive(Clone, PartialEq, Eq)] pub struct Quiet(String);
/// The word that opens a `Quiet`. It is not in the SDK, so no plugin can say it: a body that is handed a secret cannot read it.
pub struct Unseal;
impl Quiet { pub fn new(s: impl Into<String>) -> Quiet { Quiet(s.into()) } pub fn open(&self, _: Unseal) -> &str { &self.0 } }
impl fmt::Debug for Quiet { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("•••") } }

impl Json {
    pub fn map<K: Into<String>>(it: impl IntoIterator<Item = (K, Json)>) -> Json { Json::Map(it.into_iter().map(|(k, v)| (k.into(), v)).collect()) }
    pub fn text(s: impl Into<String>) -> Json { Json::Text(s.into()) }
    pub fn get(&self, key: &str) -> &Json {
        match self { Json::Map(m) => m.get(key).unwrap_or(&Json::Null), Json::List(l) => key.parse::<usize>().ok().and_then(|i| l.get(i)).unwrap_or(&Json::Null), _ => &Json::Null }
    }
    /// `/a/b/0`
    pub fn at(&self, path: &str) -> &Json { path.split('/').filter(|p| !p.is_empty()).fold(self, |j, p| j.get(p)) }
    pub fn put(&mut self, path: &str, value: Json) {
        let mut here = self;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if let (Json::List(l), Ok(i)) = (&mut *here, part.parse::<usize>()) && i < l.len() {
                let Json::List(l) = here else { return };
                here = &mut l[i];
                continue;
            }
            if !matches!(here, Json::Map(_)) { *here = Json::Map(BTreeMap::new()) }
            let Json::Map(m) = here else { return };
            here = m.entry(part.to_string()).or_default();
        }
        *here = value;
    }
    pub fn cut(&mut self, path: &str) -> Option<Json> {
        let (up, last) = path.rsplit_once('/')?;
        let mut here = self;
        for part in up.split('/').filter(|p| !p.is_empty()) {
            here = match here { Json::Map(m) => m.get_mut(part)?, Json::List(l) => l.get_mut(part.parse::<usize>().ok()?)?, _ => return None };
        }
        match here { Json::Map(m) => m.remove(last), _ => None }
    }
    pub fn any(&self, f: &dyn Fn(&Json) -> bool) -> bool { f(self) || match self { Json::Map(m) => m.values().any(|v| v.any(f)), Json::List(l) => l.iter().any(|v| v.any(f)), _ => false } }
    pub fn as_str(&self) -> Option<&str> { if let Json::Text(s) = self { Some(s) } else { None } }
    pub fn items(&self) -> &[Json] { if let Json::List(l) = self { l } else { &[] } }
    pub fn parse(s: &str) -> Result<Json, Fault> {
        let mut p = Parser { b: s.as_bytes(), i: 0 };
        let v = p.value()?;
        p.ws();
        if p.i == p.b.len() { Ok(v) } else { Err(p.bad("text after the value")) }
    }
}
impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"), Json::Hidden(n) => write!(f, "\"<hidden {n}>\""), Json::Clear(_) => f.write_str("\"•••\""), Json::Bool(b) => write!(f, "{b}"), Json::Num(n) => write!(f, "{n}"), Json::Text(s) => quote(s, f),
            Json::List(l) => { f.write_str("[")?; for (i, v) in l.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "{v}")? } f.write_str("]") }
            Json::Map(m) => { f.write_str("{")?; for (i, (k, v)) in m.iter().enumerate() { if i > 0 { f.write_str(",")? } quote(k, f)?; write!(f, ":{v}")? } f.write_str("}") }
        }
    }
}
fn quote(s: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("\"")?;
    for c in s.chars() { match c { '"' => f.write_str("\\\"")?, '\\' => f.write_str("\\\\")?, '\n' => f.write_str("\\n")?, c => write!(f, "{c}")? } }
    f.write_str("\"")
}
struct Parser<'a> { b: &'a [u8], i: usize }
impl Parser<'_> {
    fn bad(&self, why: &str) -> Fault { Fault::wrong(format!("json at {}: {why}", self.i)) }
    fn ws(&mut self) { while self.b.get(self.i).is_some_and(u8::is_ascii_whitespace) { self.i += 1 } }
    fn eat(&mut self, c: u8) -> bool { self.ws(); if self.b.get(self.i) == Some(&c) { self.i += 1; true } else { false } }
    fn word(&mut self, w: &str, v: Json) -> Result<Json, Fault> { if self.b[self.i..].starts_with(w.as_bytes()) { self.i += w.len(); Ok(v) } else { Err(self.bad("unknown word")) } }
    fn text(&mut self) -> Result<String, Fault> {
        let mut out = Vec::new();
        loop {
            match self.b.get(self.i).copied() {
                None => return Err(self.bad("open text")),
                Some(b'"') => { self.i += 1; return String::from_utf8(out).map_err(|_| self.bad("utf8")) }
                Some(b'\\') => { let c = self.b.get(self.i + 1).copied().ok_or_else(|| self.bad("escape"))?; out.push(if c == b'n' { b'\n' } else { c }); self.i += 2 }
                Some(c) => { out.push(c); self.i += 1 }
            }
        }
    }
    fn value(&mut self) -> Result<Json, Fault> {
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'{') => { self.i += 1; let mut m = BTreeMap::new(); if self.eat(b'}') { return Ok(Json::Map(m)) }
                loop { if !self.eat(b'"') { return Err(self.bad("key")) } let k = self.text()?; if !self.eat(b':') { return Err(self.bad("colon")) } m.insert(k, self.value()?);
                    if self.eat(b'}') { return Ok(Json::Map(m)) } if !self.eat(b',') { return Err(self.bad("comma")) } } }
            Some(b'[') => { self.i += 1; let mut l = Vec::new(); if self.eat(b']') { return Ok(Json::List(l)) }
                loop { l.push(self.value()?); if self.eat(b']') { return Ok(Json::List(l)) } if !self.eat(b',') { return Err(self.bad("comma")) } } }
            Some(b'"') => { self.i += 1; self.text().map(Json::Text) }
            Some(b't') => self.word("true", Json::Bool(true)), Some(b'f') => self.word("false", Json::Bool(false)), Some(b'n') => self.word("null", Json::Null),
            _ => { let from = self.i; while self.b.get(self.i).is_some_and(|c| c.is_ascii_digit() || *c == b'-') { self.i += 1 }
                std::str::from_utf8(&self.b[from..self.i]).ok().and_then(|s| s.parse().ok()).map(Json::Num).ok_or_else(|| self.bad("value")) }
        }
    }
}
