//! Data, and where the values that are not there yet come from. Data never becomes code.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, PartialEq)]
pub struct Secret(String, bool);
impl Secret {
    /// Something that was no text stood where a secret can stand. Nothing of it is left.
    pub fn junk() -> Secret {
        Secret(String::new(), true)
    }
    pub fn is_junk(&self) -> bool {
        self.1
    }
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into(), false)
    }
    /// The only way to the text.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        // Stand-in for `zeroize`.
        let len = self.0.len();
        self.0.clear();
        self.0.extend(std::iter::repeat_n('\0', len));
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum From {
    Expression {
        text: String,
    },
    Template {
        text: String,
    },
    Reference {
        node: String,
        output: String,
    },
    Use {
        id: String,
        of: String,
    },
    /// A secret that is stored elsewhere under `id`.
    Held {
        id: String,
    },
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Source {
    #[serde(flatten)]
    pub from: From,
    /// The result is an answer to this older form and is moved before it is checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaks: Option<Speaks>,
    /// What an empty result means, when the older form said something else than this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nothing: Option<Value>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Speaks {
    pub form: String,
    pub at: String,
}
impl Source {
    pub fn is_computed(&self) -> bool {
        matches!(
            self.from,
            From::Expression { .. } | From::Template { .. } | From::Reference { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Tree {
    /// A scalar or null, never a list or an object.
    Leaf(Value),
    List(Vec<Tree>),
    Object(BTreeMap<String, Tree>),
    From(Source),
    Sealed(Secret),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Value")]
pub struct Placed {
    pub path: String,
    #[serde(flatten)]
    pub source: Source,
}
#[derive(Deserialize)]
struct PlacedIn {
    path: String,
    #[serde(flatten)]
    source: Source,
}
/// A word that nobody reads is refused; it is not dropped.
impl TryFrom<Value> for Placed {
    type Error = String;
    fn try_from(v: Value) -> Result<Placed, String> {
        let PlacedIn { path, source } = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        let p = Placed { path, source };
        let known = serde_json::to_value(&p).map_err(|e| e.to_string())?;
        let mut all = v.as_object().into_iter().flatten();
        match all.find(|(k, v)| known.get(k.as_str()).is_none() && !v.is_null()) {
            Some((k, _)) => Err(format!("nobody reads `{k}` in a source")),
            None => Ok(p),
        }
    }
}
/// What the form of today has no place for, or does not ask for any more. Never a secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    pub form: String,
    pub path: String,
    pub why: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub value: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Placed>,
    /// For a value that shares its new spelling with another one: that spelling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub became: Option<Value>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stored {
    pub form: String,
    pub data: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Placed>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<Kept>,
}
/// The number of a row, written in one way only: no `00`, no `+1`.
pub fn row(key: &str) -> Option<usize> {
    let plain = key.bytes().all(|b| b.is_ascii_digit()) && (key == "0" || !key.starts_with('0'));
    key.parse().ok().filter(|_| plain)
}
pub fn esc(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}
pub fn unesc(key: &str) -> String {
    key.replace("~1", "/").replace("~0", "~")
}

impl std::convert::From<Value> for Tree {
    fn from(v: Value) -> Tree {
        match v {
            Value::Array(a) => Tree::List(a.into_iter().map(Tree::from).collect()),
            Value::Object(o) => Tree::Object(o.into_iter().map(|(k, v)| (k, v.into())).collect()),
            leaf => Tree::Leaf(leaf),
        }
    }
}
impl Tree {
    pub fn is_null(&self) -> bool {
        matches!(self, Tree::Leaf(Value::Null))
    }
    pub fn object() -> Tree {
        Tree::Object(BTreeMap::new())
    }
    pub fn read(data: Value, sources: Vec<Placed>) -> Result<Tree, String> {
        let mut tree = Tree::from(data);
        for p in sources {
            // `~2`, or `~` alone, is a second spelling of one place.
            if p.path.split('/').any(|k| esc(&unesc(k)) != k) {
                return Err(format!("`{}` is not written as an address", p.path));
            }
            match tree.at_mut(&p.path) {
                Some(t) if t.is_null() => *t = Tree::From(p.source),
                _ => return Err(format!("the source at `{}` has no empty place", p.path)),
            }
        }
        Ok(tree)
    }
    pub fn at_mut(&mut self, path: &str) -> Option<&mut Tree> {
        path.split('/').skip(1).try_fold(self, |t, key| match t {
            Tree::Object(o) => o.get_mut(&unesc(key)),
            Tree::List(l) => l.get_mut(row(key)?),
            _ => None,
        })
    }
    pub fn at(&self, path: &str) -> Option<&Tree> {
        path.split('/').skip(1).try_fold(self, |t, key| match t {
            Tree::Object(o) => o.get(&unesc(key)),
            Tree::List(l) => l.get(row(key)?),
            _ => None,
        })
    }
    /// Take the value out. In a list an empty place stays.
    pub fn cut(&mut self, path: &str) -> Option<Tree> {
        let (parent, key) = path.rsplit_once('/')?;
        match self.at_mut(parent)? {
            Tree::Object(o) => o.remove(&unesc(key)),
            Tree::List(l) => {
                let slot = l.get_mut(row(key)?)?;
                Some(std::mem::replace(slot, Tree::Leaf(Value::Null)))
            }
            _ => None,
        }
    }
    /// Write into groups, which are made on the way. `false`: something else stands in the way.
    pub fn put(&mut self, path: &str, v: Tree) -> bool {
        let mut t = self;
        for key in path.split('/').skip(1) {
            if t.is_null() {
                *t = Tree::object()
            }
            t = match t {
                Tree::Object(o) => o.entry(unesc(key)).or_insert(Tree::Leaf(Value::Null)),
                Tree::List(l) => match row(key).and_then(|i| l.get_mut(i)) {
                    Some(t) => t,
                    None => return false,
                },
                _ => return false,
            }
        }
        *t = v;
        true
    }
    /// Plain JSON; sources and secrets are `null`.
    pub fn json(&self) -> Value {
        match self {
            Tree::Leaf(v) => v.clone(),
            Tree::List(l) => l.iter().map(Tree::json).collect(),
            Tree::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), v.json()))
                    .collect::<Map<_, _>>(),
            ),
            Tree::From(_) | Tree::Sealed(_) => Value::Null,
        }
    }
    pub fn walk<'a>(&'a self, path: &str, f: &mut dyn FnMut(&str, &'a Tree)) {
        f(path, self);
        match self {
            Tree::List(l) => l
                .iter()
                .enumerate()
                .for_each(|(i, t)| t.walk(&format!("{path}/{i}"), f)),
            Tree::Object(o) => o
                .iter()
                .for_each(|(k, t)| t.walk(&format!("{path}/{}", esc(k)), f)),
            _ => {}
        }
    }
    pub fn computed(&self) -> Vec<String> {
        let mut out = vec![];
        self.walk("", &mut |p, t| {
            if matches!(t, Tree::From(s) if s.is_computed()) {
                out.push(p.to_owned())
            }
        });
        out
    }
    pub fn sources(&self) -> Vec<Placed> {
        let mut out = vec![];
        self.walk("", &mut |p, t| {
            if let Tree::From(s) = t {
                out.push(Placed {
                    path: p.into(),
                    source: s.clone(),
                })
            }
        });
        out
    }
}
impl std::convert::From<From> for Source {
    fn from(from: From) -> Source {
        Source {
            from,
            speaks: None,
            nothing: None,
        }
    }
}
impl Stored {
    /// From the bytes of a store or a request. A key that stands twice is refused.
    pub fn read(text: &str) -> Result<Stored, Vec<crate::Finding>> {
        let v = crate::read_json(text)?;
        serde_json::from_value(v).map_err(|_| {
            let (path, code) = (String::new(), "not_a_stored_document".to_owned());
            vec![crate::Finding {
                path,
                code,
                params: Value::Null,
                only_if: None,
            }]
        })
    }
    /// Every form that is needed to read this one: its own, those that its expressions speak, and
    /// those of what is kept. A shelf may forget a form only when no stored document names it.
    pub fn forms(&self) -> std::collections::BTreeSet<&str> {
        fn said(p: &[Placed]) -> impl Iterator<Item = &str> {
            p.iter()
                .filter_map(|p| p.source.speaks.as_ref())
                .map(|s| s.form.as_str())
        }
        let mut all: std::collections::BTreeSet<&str> = said(&self.sources).collect();
        all.insert(&self.form);
        for k in &self.kept {
            all.insert(&k.form);
            all.extend(said(&k.sources))
        }
        all
    }
    pub fn tree(&self) -> Result<Tree, String> {
        Tree::read(self.data.clone(), self.sources.clone())
    }
    pub fn to_json(&self) -> Value {
        json!(self)
    }
}
