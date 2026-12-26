//! A small JSON value: stands for `serde_json::Value`. A secret inside it prints as `<secret>`; only a transport calls `open_text`.
use std::{collections::BTreeMap, fmt};
#[derive(Clone, Default, PartialEq)]
pub enum Json { #[default] Null, Bool(bool), Num(i64), Str(String), List(Vec<Json>), Obj(BTreeMap<String, Json>), Secret(String) }
impl Json {
    /// With the secrets in it: for the wire, never for a row or a log.
    pub(crate) fn open_text(&self) -> String { let mut t = String::new(); let _ = self.put(&mut t, true); t }
    pub fn obj<const N: usize>(f: [(&str, Json); N]) -> Self { Self::Obj(f.into_iter().map(|(k, v)| (k.to_string(), v)).collect()) }
    pub fn get(&self, k: &str) -> &Json { match self { Self::Obj(o) => o.get(k).unwrap_or(&Self::Null), _ => &Self::Null } }
    pub fn has_secret(&self) -> bool { match self { Self::Secret(_) => true, Self::List(l) => l.iter().any(Self::has_secret), Self::Obj(o) => o.values().any(Self::has_secret), _ => false } }
    /// All of it under the seal of the store, and back.
    pub fn sealed(&self) -> Self { Self::Secret(self.open_text()) }
    pub fn unsealed(&self) -> Result<Self, String> { match self { Self::Secret(t) => Self::parse(t), v => Ok(v.clone()) } }
    pub fn num(&self) -> i64 { if let Self::Num(n) = self { *n } else { 0 } }
    pub fn str(&self) -> Option<&str> { if let Self::Str(s) = self { Some(s) } else { None } }
    pub fn list(&self) -> &[Json] { if let Self::List(l) = self { l } else { &[] } }
    /// `/a/0/b`; `lists` says whether a segment may count rows.
    pub fn at(&self, path: &str, lists: bool) -> Option<&Json> {
        path.split('/').skip(1).try_fold(self, |v, s| match v { Self::Obj(o) => o.get(s), Self::List(l) if lists => l.get(s.parse::<usize>().ok()?), _ => None })
    }
    pub fn at_mut(&mut self, path: &str) -> Option<&mut Json> {
        path.split('/').skip(1).try_fold(self, |v, s| match v { Self::Obj(o) => o.get_mut(s), Self::List(l) => l.get_mut(s.parse::<usize>().ok()?), _ => None })
    }
    pub fn parse(t: &str) -> Result<Self, String> {
        let mut p = P { b: t.as_bytes(), i: 0 }; let v = p.value()?; p.ws();
        if p.i == p.b.len() { Ok(v) } else { Err(format!("text after the value at {}", p.i)) }
    }
}
impl fmt::Debug for Json { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.put(f, false) } } // `{:?}` is not a way around `<secret>`
impl From<bool> for Json { fn from(b: bool) -> Self { Self::Bool(b) } }
impl From<&str> for Json { fn from(s: &str) -> Self { Self::Str(s.into()) } }
impl From<String> for Json { fn from(s: String) -> Self { Self::Str(s) } }
impl From<i64> for Json { fn from(n: i64) -> Self { Self::Num(n) } }
impl fmt::Display for Json { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.put(f, false) } }
impl Json {
    fn put(&self, f: &mut dyn fmt::Write, open: bool) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"), Self::Bool(b) => write!(f, "{b}"), Self::Num(n) => write!(f, "{n}"), Self::Str(s) => write!(f, "{s:?}"),
            Self::Secret(s) => if open { write!(f, "{s:?}") } else { f.write_str("\"<secret>\"") },
            Self::List(l) => { f.write_str("[")?; for (i, v) in l.iter().enumerate() { if i > 0 { f.write_str(",")? } v.put(f, open)? } f.write_str("]") }
            Self::Obj(o) => { f.write_str("{")?; for (i, (k, v)) in o.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "{k:?}:")?; v.put(f, open)? } f.write_str("}") }
        }
    }
}
/// Stands for SHA-256.
pub fn digest(t: &str) -> String { use std::hash::{DefaultHasher, Hash, Hasher}; let mut h = DefaultHasher::new(); t.hash(&mut h); format!("{:016x}", h.finish()) }
struct P<'a> { b: &'a [u8], i: usize }
impl P<'_> {
    fn ws(&mut self) { while self.b.get(self.i).is_some_and(u8::is_ascii_whitespace) { self.i += 1 } }
    fn eat(&mut self, c: u8) -> bool { self.ws(); let y = self.b.get(self.i) == Some(&c); if y { self.i += 1 } y }
    fn word(&mut self, w: &str, v: Json) -> Result<Json, String> { if self.b[self.i..].starts_with(w.as_bytes()) { self.i += w.len(); Ok(v) } else { Err(format!("bad word at {}", self.i)) } }
    fn string(&mut self) -> Result<String, String> {
        if !self.eat(b'"') { return Err(format!("text expected at {}", self.i)) }
        let mut out = Vec::new();
        loop { match self.b.get(self.i).ok_or("open text")? {
            b'"' => { self.i += 1; return String::from_utf8(out).map_err(|e| e.to_string()) }
            b'\\' => { out.push(match self.b.get(self.i + 1) { Some(b'n') => b'\n', Some(c) => *c, None => return Err("open text".into()) }); self.i += 2 }
            c => { out.push(*c); self.i += 1 }
        } }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.b.get(self.i).ok_or("value expected")? {
            b'n' => self.word("null", Json::Null), b't' => self.word("true", Json::Bool(true)), b'f' => self.word("false", Json::Bool(false)),
            b'"' => Ok(Json::Str(self.string()?)),
            b'[' => { self.i += 1; let mut l = vec![]; if self.eat(b']') { return Ok(Json::List(l)) }
                loop { l.push(self.value()?); if self.eat(b']') { return Ok(Json::List(l)) } if !self.eat(b',') { return Err(format!("`,` expected at {}", self.i)) } } }
            b'{' => { self.i += 1; let mut o = BTreeMap::new(); if self.eat(b'}') { return Ok(Json::Obj(o)) }
                loop { let k = self.string()?; if !self.eat(b':') { return Err(format!("`:` expected at {}", self.i)) } let v = self.value()?;
                    if o.insert(k.clone(), v).is_some() { return Err(format!("`{k}` twice")) }
                    if self.eat(b'}') { return Ok(Json::Obj(o)) } if !self.eat(b',') { return Err(format!("`,` expected at {}", self.i)) } } }
            _ => { let s = self.i; while self.b.get(self.i).is_some_and(|c| c.is_ascii_digit() || *c == b'-') { self.i += 1 }
                std::str::from_utf8(&self.b[s..self.i]).ok().and_then(|t| t.parse().ok()).map(Json::Num).ok_or(format!("bad value at {s}")) }
        }
    }
}
