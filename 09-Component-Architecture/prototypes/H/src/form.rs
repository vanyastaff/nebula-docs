//! The form: values and needs in one struct. Lives in `nebula-schema` (Shape, Field) and `nebula-component` (Use, Rows, Call).
use crate::{Fault, ability::{Ability, Holds, Link, Want}, gate::{Gated, Life, Opens, Ops, Right, Sent}, json::Json};
use std::{collections::BTreeMap, future::Future, marker::PhantomData, pin::Pin, sync::Arc};

/// What a form looks like, known without an instance. A name in it is a Rust field or variant name.
#[derive(Clone, Copy)]
pub enum Shape {
    Value(&'static str),
    Need(Want),
    Group(&'static [Spot]),
    Choice(&'static [Spot]),            // stored as {"<variant>": {..}}, so an address names the variant
    Maybe(&'static Shape),
    List(&'static Shape),               // plain values only
    Ports(&'static [&'static str]),     // the exits of a node; never in a form
    Rows(&'static Shape),               // every row is a record of its own
    Call(&'static Shape),               // another component, filled in: a record of its own; it has to give this
    May(&'static Sent),                 // the right to send one request; no data and no source can stand there
}
/// `about`: the doc comment. `host`: a field beside it that holds the address, or `=host` as a fact. `tuning`: says how, not where: an edit of it moves nothing.
#[derive(Clone, Copy)]
pub struct Spot { pub name: &'static str, pub about: &'static str, pub shape: Shape, pub options: Option<OptionsRow>, pub host: &'static str, pub tuning: bool }
#[derive(Clone, Copy)]
pub struct OptionsRow { pub key: &'static str, pub reads: Shape, pub load: fn(Filled, Arc<Life>) -> Fut<'static, Result<Vec<String>, Fault>> }
pub type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false }
    let mut i = 0; while i < a.len() { if a[i] != b[i] { return false } i += 1 } true
}
/// `host = "api.acme.io"` is an address, `host = "base_url"` a field.
pub const fn literal(h: &str) -> bool { let h = h.as_bytes(); let mut i = 0; while i < h.len() { if h[i] == b'.' { return true } i += 1 } false }
impl Shape {
    pub const fn holds_need(&self) -> bool {
        match self {
            Self::Need(_) | Self::Rows(_) | Self::Call(_) | Self::May(_) => true, Self::Value(_) | Self::Ports(_) => false,
            Self::Maybe(s) | Self::List(s) => s.holds_need(),
            Self::Group(f) | Self::Choice(f) => { let mut i = 0; while i < f.len() { if f[i].shape.holds_need() { return true } i += 1 } false }
        }
    }
    /// Somewhere in it a need whose holder can read a secret, or a right to send.
    pub const fn holds(&self, login: bool) -> bool {
        match self {
            Self::Need(w) => login && matches!(w.holds, Holds::Login), Self::May(_) => !login, Self::Value(_) | Self::Ports(_) | Self::Call(_) => false, Self::Maybe(s) | Self::List(s) | Self::Rows(s) => s.holds(login),
            Self::Group(f) | Self::Choice(f) => { let mut i = 0; while i < f.len() { if f[i].shape.holds(login) { return true } i += 1 } false }
        }
    }
    pub fn holds_secret(&self) -> bool { match self { Self::Value(k) => *k == "secret", Self::Maybe(s) | Self::List(s) => s.holds_secret(), Self::Group(f) | Self::Choice(f) => f.iter().any(|s| s.shape.holds_secret()), _ => false } }
    /// Abilities in it whose owner has not said what they do.
    pub fn unknown(&self, at: &str, out: &mut Vec<(String, &'static str)>) { match self { Self::Need(w) if w.holds == Holds::Unknown => out.push((at.into(), w.key)), Self::Maybe(s) | Self::Rows(s) => s.unknown(at, out), Self::Group(f) | Self::Choice(f) => for s in *f { s.shape.unknown(&format!("{at}/{}", s.name), out) }, _ => {} } }
    const fn like(&self, other: &Shape) -> bool {
        match (self, other) { (Self::Value(a), Self::Value(b)) => same(a, b), (Self::Need(a), Self::Need(b)) => same(a.key, b.key) && a.major == b.major,
            (Self::Maybe(a), Self::Maybe(b)) | (Self::List(a), Self::List(b)) => a.like(b), _ => false }
    }
    /// The derive writes `const _: () = <Self as Field>::SHAPE.check();` under the struct, so a mistake is reported there.
    pub const fn check(&self) {
        if let Self::Group(f) | Self::Choice(f) = self {
            let mut i = 0;
            while i < f.len() {
                f[i].shape.check(); assert!(matches!(f[i].shape, Self::May(_)) || !f[i].shape.holds(false), "a right to send (`May<..>`) stands at the top of a form: it has one name there, and rows use `send_each`");
                if let Some(o) = &f[i].options && let Self::Group(reads) = &o.reads {
                    let mut r = 0;
                    while r < reads.len() {
                        let mut k = 0; let mut found = false;
                        while k < f.len() { if same(f[k].name, reads[r].name) && f[k].shape.like(&reads[r].shape) { found = true } k += 1 }
                        assert!(found, "the options of a field read a field that does not stand beside it with the same name and type");
                        r += 1;
                    }
                }
                if !f[i].host.is_empty() && !literal(f[i].host) {
                    let mut k = 0; let mut found = false;
                    while k < f.len() { if same(f[k].name, f[i].host) { found = true } k += 1 }
                    assert!(found, "`host = ..` names no field beside the need");
                }
                i += 1;
            }
        }
    }
    /// The shape at an address made of names. A row or a call ends the way: nothing behind it has an address from here.
    pub fn at(&self, path: &str) -> Option<Shape> {
        path.split('/').skip(1).try_fold(*self, |s, name| match s.bare() { Self::Group(f) | Self::Choice(f) => f.iter().find(|x| x.name == name).map(|x| x.shape), _ => None })
    }
    /// The same values without the secrets of this form.
    pub fn hide(self, v: &Json) -> Json { match (self, v) {
        (_, Json::Null) => Json::Null, (Self::Value("secret"), _) => Json::Secret(String::new()), (Self::Maybe(s), v) => s.hide(v), (Self::List(s), Json::List(l)) => Json::List(l.iter().map(|v| s.hide(v)).collect()),
        (Self::Group(f) | Self::Choice(f), Json::Obj(o)) => Json::Obj(o.iter().map(|(k, v)| (k.clone(), f.iter().find(|s| s.name == k).map_or(Json::Secret(String::new()), |s| s.shape.hide(v)))).collect()), _ => v.clone() } }
    /// An answer from outside: what the author did not name is left out, so a new field at the service breaks nobody. Forms and marks are never read like this.
    pub fn answer(self, v: &Json) -> Json { match (self, v) {
        (Self::Maybe(s), v) => s.answer(v), (Self::List(s), Json::List(l)) => Json::List(l.iter().map(|v| s.answer(v)).collect()),
        (Self::Group(f), Json::Obj(o)) => Json::Obj(f.iter().filter_map(|s| Some((s.name.to_string(), s.shape.answer(o.get(s.name)?)))).collect()), _ => v.clone() } }
    /// The same values with the secrets of this form under the seal of the store.
    pub fn seal(self, v: &Json) -> Json { match (self, v) {
        (Self::Value("secret"), Json::Str(t)) => Json::Secret(t.clone()), (Self::Maybe(s), v) => s.seal(v), (Self::List(s), Json::List(l)) => Json::List(l.iter().map(|v| s.seal(v)).collect()),
        (Self::Group(f) | Self::Choice(f), Json::Obj(o)) => Json::Obj(o.iter().map(|(k, v)| (k.clone(), f.iter().find(|s| s.name == k).map_or(v.clone(), |s| s.shape.seal(v)))).collect()), _ => v.clone() } }
    /// What says where a connection leads: everything but its secrets and what is marked `tuning`.
    pub fn place(self, v: &Json) -> Json { match (self, v) {
        (Self::Value("secret"), _) => Json::Null, (Self::Maybe(s), v) => s.place(v),
        (Self::Group(f) | Self::Choice(f), Json::Obj(o)) => Json::Obj(o.iter().filter_map(|(k, v)| { let s = f.iter().find(|s| s.name == k)?; (!s.tuning && (*v != Json::Null || s.shape.holds_need())).then(|| (k.clone(), s.shape.place(v))) }).collect()), _ => v.clone() } }
    /// For the catalog.
    pub fn told(self) -> Json { match self { Self::Value(k) => k.into(), Self::Ports(p) => Json::obj([("one port of", Json::List(p.iter().map(|p| (*p).into()).collect()))]), Self::Need(w) => format!("-> {}@{}", w.key, w.major).into(), Self::Maybe(s) => Json::obj([("maybe", s.told())]), Self::List(s) => Json::List(vec![s.told()]), Self::Rows(s) => Json::obj([("rows", s.told())]), Self::Call(s) => Json::obj([("call, gives", s.told())]),
        Self::May(s) => s.request.into(), Self::Group(f) => Json::Obj(f.iter().filter(|s| !matches!(s.shape, Self::May(_))).map(|s| (s.name.to_string(), if s.about.is_empty() { s.shape.told() } else { Json::obj([("is", s.shape.told()), ("about", s.about.into())]) })).collect()), Self::Choice(f) => Json::obj([("one of", Self::Group(f).told())]) } }
    /// Whether a value of `self` can stand where `want` is expected.
    pub fn fits(&self, want: &Shape) -> bool { match (self, want) { (_, Self::Value("any")) => true, (Self::Value(a), Self::Value(b)) => a == b, (a, Self::Maybe(b)) => a.bare().fits(b), (Self::List(a), Self::List(b)) => a.fits(b),
        (Self::Group(a), Self::Group(b)) => b.iter().all(|w| match a.iter().find(|s| s.name == w.name) { Some(s) => s.shape.fits(&w.shape), None => matches!(w.shape, Self::Maybe(_)) }), _ => false } }
    pub const fn bare(self) -> Shape { match self { Self::Maybe(s) => s.bare(), s => s } }
}

/// What the engine hands to a form: data, and next to it things that data cannot be.
pub enum Filled { Data(Json), Group(BTreeMap<String, Filled>), List(Vec<Filled>), Live(Link), Rows(String, Vec<(String, Filled)>), Call(String, Arc<dyn CallCard>), May(Right) }
/// What the holder of a nested call may know: no engine type and no connection.
pub trait CallCard: Send + Sync { fn about(&self) -> String; fn holes(&self) -> Vec<(String, String)>; }
impl Filled {
    pub fn of(v: Json) -> Self {
        match v { Json::Obj(o) => Self::Group(o.into_iter().map(|(k, v)| (k, Self::of(v))).collect()), Json::List(l) => Self::List(l.into_iter().map(Self::of).collect()), v => Self::Data(v) }
    }
    pub fn variant(self) -> Result<(String, Filled), Fault> { let mut at = self.group()?; match (at.0.pop_first(), at.0.is_empty()) { (Some(v), true) => Ok(v), _ => Err(Fault::bad("exactly one variant expected")) } }
    pub fn json(self) -> Result<Json, Fault> {
        Ok(match self { Self::Data(v) => v, Self::Group(g) => Json::Obj(g.into_iter().map(|(k, v)| Ok((k, v.json()?))).collect::<Result<_, Fault>>()?),
            Self::List(l) => Json::List(l.into_iter().map(Self::json).collect::<Result<_, _>>()?), _ => return Err(Fault::NotData) })
    }
    pub fn set(&mut self, path: &str, to: Filled) -> Result<(), Fault> {
        let place = path.split('/').skip(1).try_fold(self, |v, s| match v { Self::Group(g) => g.get_mut(s), Self::List(l) => l.get_mut(s.parse::<usize>().ok()?), _ => None });
        *place.ok_or_else(|| Fault::bad(format!("no place {path}")))? = to; Ok(())
    }
    /// The rights of a form, put in by the engine and by nobody else.
    pub(crate) fn with_rights(mut self, shape: &Shape) -> Self { if let (Self::Group(g), Shape::Group(f)) = (&mut self, shape) { for s in *f { if let Shape::May(_) = s.shape { g.insert(s.name.into(), Self::May(Right(s.name.into()))); } } } self }
    pub fn group(self) -> Result<Fields, Fault> { match self { Self::Group(g) => Ok(Fields(g)), Self::Data(Json::Null) => Ok(Fields(BTreeMap::new())), _ => Err(Fault::bad("a group of fields expected")) } }
}
pub struct Fields(pub BTreeMap<String, Filled>);
impl Fields {
    pub fn take<T: Field>(&mut self, name: &str) -> Result<T, Fault> {
        let got = match self.0.remove(name) { None | Some(Filled::Data(Json::Null)) => T::absent().ok_or_else(|| Fault::bad("missing")), Some(v) => T::read(v) };
        got.map_err(|e| Fault::At(format!("/{name}"), Box::new(e)))
    }
    pub fn done(self) -> Result<(), Fault> { match self.0.into_keys().next() { None => Ok(()), Some(k) => Err(Fault::bad(format!("no field `{k}`"))) } }
}

/// Something that can be a field. The derive implements it for a struct or an enum from its fields.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot be a field of a form", note = "derive `Form` (may hold needs) or `Data` (plain) for it; a connection is `Use<..>`")]
pub trait Field: Sized + Send + Sync + 'static {
    const SHAPE: Shape;
    fn read(at: Filled) -> Result<Self, Fault>;
    fn absent() -> Option<Self> { None }
}
/// Plain data: it can also be written. Outputs, events, cursors, tickets. In Nebula: `HasSchema + Serialize + DeserializeOwned`.
#[diagnostic::on_unimplemented(message = "`{Self}` is no plain data", note = "derive `Data` for it; a type with a `Use<..>` in it can never be plain data")]
pub trait Data: Field + Clone { fn write(&self) -> Json; }

macro_rules! plain { ($($t:ty, $n:literal, $p:pat => $r:expr, $s:ident => $w:expr;)*) => { $(
    impl Field for $t { const SHAPE: Shape = Shape::Value($n); fn read(at: Filled) -> Result<Self, Fault> { match at.json()? { $p => Ok($r), v => Err(Fault::bad(format!(concat!($n, " expected, found {}"), v))) } } }
    impl Data for $t { fn write(&self) -> Json { let $s = self; $w } } )* } }
plain! { String, "text", Json::Str(s) => s, s => Json::Str(s.clone()); i64, "number", Json::Num(n) => n, n => Json::Num(*n); bool, "yes or no", Json::Bool(b) => b, b => Json::Bool(*b); }
/// A secret in a form of a credential. It is `Field` and not `Data`: no output, event, ticket or mark can hold one. `seal` puts it into a body that prints as `<secret>`.
#[derive(Clone)]
pub struct Secret(String);
impl Secret { pub fn new(s: impl Into<String>) -> Self { Self(s.into()) } /** Only where a client is opened, a request is signed or an operation is sent: the body of a step has no pass. */ pub fn expose(&self, _: &impl Opens) -> &str { &self.0 } pub(crate) fn open(&self) -> &str { &self.0 } pub fn seal(&self) -> Json { Json::Secret(self.0.clone()) } }
impl Field for Secret { const SHAPE: Shape = Shape::Value("secret"); fn read(at: Filled) -> Result<Self, Fault> { match at.json()? { Json::Str(s) | Json::Secret(s) => Ok(Self(s)), _ => Err(Fault::bad("a secret expected")) } } }
/// A file, or anything too big for a journal. The value is only what points at the bytes; they lie in the store of the tenant under their digest, so that a second life keeps the same file once. Made by `cx.file(..)`, read by `cx.bytes(&file)`.
#[derive(Clone, Debug, PartialEq)] pub struct File { pub name: String, pub media_type: String, pub size: i64, pub(crate) digest: String }
impl Field for File { const SHAPE: Shape = Shape::Value("file"); fn read(at: Filled) -> Result<Self, Fault> { let j = at.json()?; match (j.get("file"), j.get("name"), j.get("media_type"), j.get("size")) { (Json::Str(d), Json::Str(n), Json::Str(t), Json::Num(s)) => Ok(Self { name: n.clone(), media_type: t.clone(), size: *s, digest: d.clone() }), _ => Err(Fault::bad(format!("a file expected, found {j}"))) } } }
impl Data for File { fn write(&self) -> Json { Json::obj([("file", self.digest.as_str().into()), ("name", self.name.as_str().into()), ("media_type", self.media_type.as_str().into()), ("size", Json::Num(self.size))]) } }
impl Field for Json { const SHAPE: Shape = Shape::Value("any"); fn read(at: Filled) -> Result<Self, Fault> { at.json() } fn absent() -> Option<Self> { Some(Json::Null) } }
impl Data for Json { fn write(&self) -> Json { self.clone() } }
impl Field for () { const SHAPE: Shape = Shape::Group(&[]); fn read(at: Filled) -> Result<Self, Fault> { at.group()?.done() } fn absent() -> Option<Self> { Some(()) } }
impl Data for () { fn write(&self) -> Json { Json::Null } }
impl<T: Field> Field for Option<T> { const SHAPE: Shape = Shape::Maybe(&T::SHAPE); fn read(at: Filled) -> Result<Self, Fault> { T::read(at).map(Some) } fn absent() -> Option<Self> { Some(None) } }
impl<T: Data> Data for Option<T> { fn write(&self) -> Json { self.as_ref().map_or(Json::Null, Data::write) } }
impl<T: Field> Field for Vec<T> {
    const SHAPE: Shape = { assert!(!T::SHAPE.holds_need(), "rows that hold a need are `Rows<_>`, not `Vec<_>`: a counted row must never decide about a connection"); Shape::List(&T::SHAPE) };
    fn read(at: Filled) -> Result<Self, Fault> { match at { Filled::List(l) => l.into_iter().enumerate().map(|(i, v)| T::read(v).map_err(|e| Fault::At(format!("/{i}"), Box::new(e)))).collect(), _ => Err(Fault::bad("a list expected")) } }
}
impl<T: Data> Data for Vec<T> { fn write(&self) -> Json { Json::List(self.iter().map(Data::write).collect()) } }

/// Rows that may hold needs. Each has a name, unique in the list, and is stored as a record of its own.
impl<T: Field> Gated for Rows<T> { const CHECKED: bool = true; }
pub struct Rows<T> { pub(crate) at: String, pub rows: Vec<Row<T>> }
pub struct Row<T> { pub name: String, pub is: T }
impl<T: Field> Field for Rows<T> {
    const SHAPE: Shape = Shape::Rows(&T::SHAPE);
    fn read(at: Filled) -> Result<Self, Fault> {
        let Filled::Rows(at, rows) = at else { return Err(Fault::NotData) };
        let rows = rows.into_iter().map(|(name, v)| match T::read(v) { Ok(is) => Ok(Row { name, is }), Err(e) => Err(Fault::At(format!("[{name}]"), Box::new(e))) }).collect::<Result<_, _>>()?;
        Ok(Self { at, rows })
    }
    fn absent() -> Option<Self> { Some(Self { at: String::new(), rows: vec![] }) }
}

/// A need: an ordinary field at any depth. There is no way to read one from data: only `Filled::Live` becomes a `Use`.
impl<A: ?Sized + Ability> Gated for Use<A> { const CHECKED: bool = true; }
pub struct Use<A: ?Sized + Ability> { pub(crate) link: Link, pub(crate) of: PhantomData<fn() -> Box<A>> }
impl<A: ?Sized + Ability> Field for Use<A> {
    const SHAPE: Shape = Shape::Need(Want::of::<A>());
    fn read(at: Filled) -> Result<Self, Fault> { match at { Filled::Live(link) => Ok(Self { link, of: PhantomData }), _ => Err(Fault::NotData) } }
}

/// Another component, or a saved workflow, filled in up to the places that are left open. The holder sees its card and never its connections. `T`: what it has to give.
pub struct Call<T = Json> { pub(crate) at: String, pub(crate) card: Arc<dyn CallCard>, of: PhantomData<fn() -> T> }
impl<T: Field> Field for Call<T> { const SHAPE: Shape = Shape::Call(&T::SHAPE); fn read(at: Filled) -> Result<Self, Fault> { match at { Filled::Call(at, card) => Ok(Self { at, card, of: PhantomData }), _ => Err(Fault::NotData) } } }

/// Options of a field. The question is a form made of the fields beside it, needs included.
pub trait Options: 'static {
    const KEY: &'static str;
    type Reads: Form;
    fn load(reads: Self::Reads, cx: &Ops<Self::Reads>) -> impl Future<Output = Result<Vec<String>, Fault>> + Send;
}
pub const fn options<O: Options>() -> OptionsRow { OptionsRow { key: O::KEY, reads: <O::Reads as Field>::SHAPE, load: |f, l| Box::pin(async move { O::load(O::Reads::read(f)?, &Ops::new(l)).await }) } }

#[diagnostic::on_unimplemented(message = "`{Self}` is not a form", note = "write `#[derive(Form)]` above the struct that a person fills in")]
pub trait Form: Field { const METADATA: ComponentMetadata; /** The form is its own request: `#[derive(Form, Write)]` with `#[on]`. */ const OWN: Option<&'static Sent> = None; }
impl Form for () { const METADATA: ComponentMetadata = ComponentMetadata { name: "", about: "" }; }
/// What the author says about it: the doc comment, first line and the rest. What the runtime admits is a `ComponentDefinition`.
#[derive(Clone, Copy, Debug, PartialEq)] pub struct ComponentMetadata { pub name: &'static str, pub about: &'static str }
