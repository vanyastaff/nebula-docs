//! `Ask` for the types of the standard library and for the types that carry a meaning.
use crate::form::Shape;
use crate::table::*;
use crate::tree::{From, Secret, Tree};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::marker::PhantomData;

/// The document has another form than the type. A checked one never has.
#[derive(Clone, Debug, PartialEq)]
pub struct Broken {
    pub at: String,
    pub want: &'static str,
}
impl Broken {
    pub fn new(want: &'static str) -> Broken {
        Broken {
            at: String::new(),
            want,
        }
    }
    pub fn under(mut self, key: &str) -> Broken {
        self.at = format!("/{key}{}", self.at);
        self
    }
}
fn leaf(v: Option<Tree>) -> Value {
    if let Some(Tree::Leaf(v)) = v {
        v
    } else {
        Value::Null
    }
}
macro_rules! ints { ($($t:ty),*) => { $(
    impl Ask for $t {
        const TY: Ty = Ty::Int(<$t>::MIN as i128, <$t>::MAX as i128);
        const ABSENT: Absence = Absence::Must;
        fn take(v: Option<Tree>) -> Result<Self, Broken> {
            let v = leaf(v);
            let n = v.as_i64().map(i128::from).or(v.as_u64().map(i128::from));
            n.and_then(|n| n.try_into().ok()).ok_or_else(|| Broken::new("a whole number"))
        }
        fn tree(&self) -> Tree {
            (json!(*self)).into()
        }
    }
    impl Decides for $t { type Plain = $t; }
)* } }
ints!(u8, u16, u32, u64, i8, i16, i32, i64);

macro_rules! plain {
    ($t:ty, $ty:expr, $want:literal, $get:expr) => {
        impl Ask for $t {
            const TY: Ty = $ty;
            const ABSENT: Absence = Absence::Must;
            fn take(v: Option<Tree>) -> Result<Self, Broken> {
                let get: fn(Value) -> Option<$t> = $get;
                get(leaf(v)).ok_or(Broken::new($want))
            }
            fn tree(&self) -> Tree {
                (json!(self)).into()
            }
        }
        impl Decides for $t {
            type Plain = $t;
        }
    };
}
plain!(bool, Ty::Bool, "yes or no", |v| v.as_bool());
plain!(f64, Ty::Number, "a number", |v| v.as_f64());
plain!(
    String,
    Ty::Text,
    "a text",
    |v| if let Value::String(s) = v {
        Some(s)
    } else {
        None
    }
);

impl Ask for Value {
    const TY: Ty = Ty::Open;
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        Ok(v.map(|t| t.json()).unwrap_or_default())
    }
    fn tree(&self) -> Tree {
        self.clone().into()
    }
}
impl Ask for Secret {
    const TY: Ty = Ty::Secret;
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        if let Some(Tree::Sealed(s)) = v {
            Ok(s)
        } else {
            Err(Broken::new("a secret"))
        }
    }
    fn tree(&self) -> Tree {
        Tree::Sealed(self.clone())
    }
}
impl<T: Ask> Ask for Option<T> {
    const TY: Ty = T::TY;
    const ABSENT: Absence = Absence::Nothing;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        v.filter(|t| !t.is_null())
            .map(|t| T::take(Some(t)))
            .transpose()
    }
    fn tree(&self) -> Tree {
        self.as_ref()
            .map(T::tree)
            .unwrap_or(Tree::Leaf(Value::Null))
    }
}
impl<T: Decides> Decides for Option<T> {
    type Plain = T::Plain;
}
/// Nothing is asked.
impl Ask for () {
    const TY: Ty = Ty::Record(&Table {
        name: "()",
        rows: &[],
        rules: &[],
        within: &[],
        dropped: &[],
        loads: &[],
    });
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        record(v).map(|_| ())
    }
    fn tree(&self) -> Tree {
        Tree::object()
    }
}
impl Rooted for () {
    const ID: &'static str = "()";
    fn edition() -> &'static Edition {
        static E: std::sync::OnceLock<Edition> = std::sync::OnceLock::new();
        E.get_or_init(|| lower(<() as Ask>::TY, 0, &[]))
    }
    fn chain() -> &'static [Edition] {
        &[]
    }
}
impl<T: Ask> Ask for Box<T> {
    const TY: Ty = T::TY;
    const ABSENT: Absence = T::ABSENT;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        T::take(v).map(Box::new)
    }
    fn tree(&self) -> Tree {
        T::tree(self)
    }
}
impl<T: Ask> Ask for Vec<T> {
    const TY: Ty = Ty::List(&T::TY);
    const ABSENT: Absence = Absence::Means(Lit::Empty, || json!([]));
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        let Some(Tree::List(l)) = v else {
            return Err(Broken::new("a list"));
        };
        let row = |(i, t)| T::take(Some(t)).map_err(|e| e.under(&format!("{i}")));
        l.into_iter().enumerate().map(row).collect()
    }
    fn tree(&self) -> Tree {
        Tree::List(self.iter().map(T::tree).collect())
    }
}
impl<T: Ask> Ask for BTreeMap<String, T> {
    const TY: Ty = Ty::Map(&T::TY);
    const ABSENT: Absence = Absence::Means(Lit::Empty, || json!({}));
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        let Some(Tree::Object(o)) = v else {
            return Err(Broken::new("a dictionary"));
        };
        o.into_iter()
            .map(|(k, t)| T::take(Some(t)).map_err(|e| e.under(&k)).map(|t| (k, t)))
            .collect()
    }
    fn tree(&self) -> Tree {
        Tree::Object(self.iter().map(|(k, t)| (k.clone(), t.tree())).collect())
    }
}

/// A chosen component of the kind `T`.
#[derive(Clone, Debug, PartialEq)]
pub struct Use<T> {
    pub id: String,
    of: PhantomData<fn() -> T>,
}
pub trait Component {
    const KEY: &'static str;
    /// The open connection, for loaders.
    type Live: std::any::Any + Send + Sync;
}
impl<T: Component> Ask for Use<T> {
    const TY: Ty = Ty::Use(T::KEY);
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        match v {
            Some(Tree::From(s)) => match s.from {
                From::Use { id, .. } => Ok(Use {
                    id,
                    of: PhantomData,
                }),
                _ => Err(Broken::new("a component")),
            },
            _ => Err(Broken::new("a component")),
        }
    }
    fn tree(&self) -> Tree {
        Tree::From(
            From::Use {
                id: self.id.clone(),
                of: T::KEY.into(),
            }
            .into(),
        )
    }
}

/// Keep, clear or set (T5). An ordinary union: absent = keep.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Patch<T> {
    #[default]
    Keep,
    Clear,
    Set(T),
}
const fn arm(key: &'static str, label: &'static str, of: Option<Ty>) -> ArmRow {
    let face = Face {
        label,
        help: "",
        example: "",
        group: "",
        look: "",
        start: None,
        loads: None,
    };
    ArmRow {
        key,
        was: "",
        of,
        face,
    }
}
impl<T: Ask> Ask for Patch<T> {
    const TY: Ty = Ty::Union(&Arms {
        name: PATCH,
        arms: &[
            arm("keep", "Keep", None),
            arm("clear", "Clear", None),
            arm("set", "Set", Some(T::TY)),
        ],
    });
    const ABSENT: Absence = Absence::Means(Lit::Key("keep"), || json!({"mode": "keep"}));
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        let (tag, value) = variant(v)?;
        match tag.as_str() {
            "keep" => Ok(Patch::Keep),
            "clear" => Ok(Patch::Clear),
            _ => T::take(value).map(Patch::Set),
        }
    }
    fn tree(&self) -> Tree {
        match self {
            Patch::Keep => tagged("keep", None),
            Patch::Clear => tagged("clear", None),
            Patch::Set(v) => tagged("set", Some(v.tree())),
        }
    }
}

/// A list or a dictionary, as itself or behind `Option` and `Patch`: `each(..)` speaks about `Of`.
#[diagnostic::on_unimplemented(message = "`{Self}` has no rows, so `each(..)` says nothing")]
pub trait Rows {
    type Of: Ask;
}
impl<T: Ask> Rows for Vec<T> {
    type Of = T;
}
impl<T: Ask> Rows for BTreeMap<String, T> {
    type Of = T;
}
impl<T: Rows> Rows for Option<T> {
    type Of = T::Of;
}
impl<T: Rows> Rows for Patch<T> {
    type Of = T::Of;
}

// ---- for the derive ----
pub fn tagged(mode: &str, value: Option<Tree>) -> Tree {
    let mut o = BTreeMap::from([("mode".to_owned(), Tree::Leaf(json!(mode)))]);
    o.extend(value.map(|v| ("value".to_owned(), v)));
    Tree::Object(o)
}
/// The parts of a `flat` field go up.
pub fn spread(o: &mut BTreeMap<String, Tree>, t: Tree) {
    if let Tree::Object(inner) = t {
        o.extend(inner)
    }
}
pub fn pick_flat<T: Ask>(o: &mut BTreeMap<String, Tree>) -> Result<T, Broken> {
    let mut mine = BTreeMap::new();
    crate::patch::for_rows(&T::TY, &mut |r| {
        mine.extend(o.remove(r.key).map(|t| (r.key.to_owned(), t)))
    });
    T::take(Some(Tree::Object(mine)))
}
pub fn record(v: Option<Tree>) -> Result<BTreeMap<String, Tree>, Broken> {
    match v {
        Some(Tree::Object(o)) => Ok(o),
        None => Ok(BTreeMap::new()),
        _ => Err(Broken::new("a record")),
    }
}
pub fn pick<T: Ask>(o: &mut BTreeMap<String, Tree>, key: &'static str) -> Result<T, Broken> {
    T::take(o.remove(key)).map_err(|e| e.under(key))
}
pub fn variant(v: Option<Tree>) -> Result<(String, Option<Tree>), Broken> {
    let mut o = record(v)?;
    match o.remove("mode") {
        Some(Tree::Leaf(Value::String(m))) => Ok((m, o.remove("value"))),
        _ => Err(Broken::new("an alternative")),
    }
}
pub fn option_key(v: Option<Tree>) -> String {
    if let Value::String(s) = leaf(v) {
        s
    } else {
        String::new()
    }
}
/// The shape names that a base may have; used by tests of coverage.
pub fn shape_word(s: &Shape) -> &'static str {
    crate::form::plain_name(s)
}
