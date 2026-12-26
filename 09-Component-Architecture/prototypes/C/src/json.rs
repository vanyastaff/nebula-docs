//! A stand-in for `serde_json`.
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Json { Null, Bool(bool), Num(i64), Str(String), List(Vec<Json>), Map(Vec<(String, Json)>), Link(Link) }

/// A chosen connection, in memory only. The parser has no text for it and its fields are private: the engine makes one from `sources`,
/// nothing a user, a webhook or a model writes can become one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Link { id: String, at: String }
impl Link {
    pub(crate) fn chosen(id: &str, at: &str) -> Self { Self { id: id.into(), at: at.into() } }
    pub fn id(&self) -> &str { &self.id }
    /// The address in the form, `/connection` or `/tools/find_issue/form/connection`.
    pub fn at(&self) -> &str { &self.at }
}

impl Json {
    pub fn map<const N: usize>(fields: [(&str, Json); N]) -> Self { Self::Map(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()) }
    pub fn text(s: impl Into<String>) -> Self { Self::Str(s.into()) }
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            Self::List(l) => key.parse::<usize>().ok().and_then(|i| l.get(i)),
            _ => None,
        }
    }
    pub fn at(&self, pointer: &str) -> Option<&Json> { pointer.split('/').skip(1).try_fold(self, |j, key| j.get(key)) }
    pub fn str(&self) -> &str { if let Self::Str(s) = self { s } else { "" } }
    /// Puts a value at an address; missing objects on the way are made.
    pub fn put(&mut self, pointer: &str, value: Json) {
        let mut here = self;
        for key in pointer.split('/').skip(1) {
            if *here == Self::Null { *here = Self::Map(vec![]) }
            here = match here {
                Self::Map(m) => {
                    let i = m.iter().position(|(k, _)| k == key).unwrap_or_else(|| { m.push((key.to_owned(), Self::Null)); m.len() - 1 });
                    &mut m[i].1
                }
                Self::List(l) => match key.parse::<usize>().ok().and_then(|i| l.get_mut(i)) { Some(j) => j, None => return },
                _ => return,
            };
        }
        *here = value;
    }
    pub fn parse(text: &str) -> Option<Json> {
        let mut p = Parser { b: text.as_bytes(), i: 0 };
        let v = p.value()?;
        p.space();
        (p.i == p.b.len()).then_some(v)
    }
}
impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Num(n) => write!(f, "{n}"),
            Self::Str(s) => write!(f, "\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")),
            Self::Link(l) => write!(f, "<{}>", l.id),
            Self::List(l) => {
                f.write_str("[")?;
                for (i, v) in l.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "{v}")? }
                f.write_str("]")
            }
            Self::Map(m) => {
                f.write_str("{")?;
                for (i, (k, v)) in m.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "\"{k}\":{v}")? }
                f.write_str("}")
            }
        }
    }
}
struct Parser<'a> { b: &'a [u8], i: usize }
impl Parser<'_> {
    fn space(&mut self) { while self.b.get(self.i).is_some_and(u8::is_ascii_whitespace) { self.i += 1 } }
    fn eat(&mut self, c: u8) -> Option<()> { self.space(); (self.b.get(self.i) == Some(&c)).then(|| self.i += 1) }
    fn word(&mut self, w: &str, v: Json) -> Option<Json> { self.b[self.i..].starts_with(w.as_bytes()).then(|| { self.i += w.len(); v }) }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = vec![];
        loop {
            match *self.b.get(self.i)? {
                b'"' => { self.i += 1; return String::from_utf8(out).ok() }
                b'\\' => { out.push(match *self.b.get(self.i + 1)? { b'n' => b'\n', c => c }); self.i += 2 }
                c => { out.push(c); self.i += 1 }
            }
        }
    }
    fn value(&mut self) -> Option<Json> {
        self.space();
        match *self.b.get(self.i)? {
            b'n' => self.word("null", Json::Null),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'"' => self.string().map(Json::Str),
            b'[' => {
                self.i += 1;
                let mut l = vec![];
                if self.eat(b']').is_some() { return Some(Json::List(l)) }
                loop { l.push(self.value()?); if self.eat(b',').is_none() { self.eat(b']')?; return Some(Json::List(l)) } }
            }
            b'{' => {
                self.i += 1;
                let mut m = vec![];
                if self.eat(b'}').is_some() { return Some(Json::Map(m)) }
                loop {
                    let k = self.string()?;
                    self.eat(b':')?;
                    m.push((k, self.value()?));
                    if self.eat(b',').is_none() { self.eat(b'}')?; return Some(Json::Map(m)) }
                }
            }
            _ => {
                let from = self.i;
                while self.b.get(self.i).is_some_and(|c| c.is_ascii_digit() || *c == b'-') { self.i += 1 }
                std::str::from_utf8(&self.b[from..self.i]).ok()?.parse().ok().map(Json::Num)
            }
        }
    }
}
