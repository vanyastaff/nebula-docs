//! Core. The thin base: what a component is, its form, its needs, its upgrades.
//! `Json`, `Form` and `form!` stand in for serde_json, serde and `#[derive(Schema)]`; `needs!` is what `#[derive(Needs)]` emits.
pub mod form;
pub mod gives;
pub mod json;
pub mod needs;
pub mod options;
pub mod stored;
pub use form::{Form, Shape};
pub use gives::{Give, Gives, LiveSet, Rotation, Thing};
pub use json::{BoxFut, Fault, Json, Miss, Stop, all, bad, wait};
pub use needs::{Bound, Count, Family, Grip, Many, Need, Needable, Needs, On, Only, Pick, Seat, Slot, Target};
pub use options::{Loader, OneOf, Options};
pub use stored::{Binding, Member, Moved, Placed, Ref, Source, SourceKind, Upgrade};

/// Names the author trait a component must implement. The marker types live next to their traits.
pub trait Kind: Send + Sync + 'static { const NAME: &'static str; }

#[derive(Clone, Debug, PartialEq)]
pub struct Metadata { pub name: &'static str, pub about: &'static str, pub version: (u32, u32) }
impl Metadata {
    pub const fn new(name: &'static str, about: &'static str) -> Self { Self { name, about, version: (1, 0) } }
    pub const fn version(mut self, major: u32, minor: u32) -> Self { self.version = (major, minor); self }
}

/// THE BASE. Four things every action, trigger, resource and credential says about itself, and how old records of it move.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a component", note = "implement `Component` for it, next to the trait of its kind")]
pub trait Component: Sized + Send + Sync + 'static {
    type Kind: Kind;
    type Config: Form;
    type Needs: Needs;
    const KEY: &'static str;
    fn metadata() -> Metadata;
    fn upgrades() -> Vec<Upgrade> { Vec::new() }
}

/// Fails the build of whoever registers a component with a bad key or two groups of one target.
pub const fn check_component<C: Component>() {
    const {
        assert!(valid_key(C::KEY), "`Component::KEY` must look like `postgres.query`");
        assert!(one_group_per_target(<C::Needs as Needs>::SLOTS), "two `Many<T>` of one `T`: use one group, the rows pick by name");
    }
}
const fn valid_key(k: &str) -> bool {
    let b = k.as_bytes(); let (mut i, mut dot) = (0, false);
    while i < b.len() { match b[i] { b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' => {}, b'.' => dot = true, _ => return false } i += 1; }
    dot
}
const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes()); if a.len() != b.len() { return false }
    let mut i = 0; while i < a.len() { if a[i] != b[i] { return false } i += 1; } true
}
const fn one_group_per_target(s: &[Slot]) -> bool {
    let mut i = 0;
    while i < s.len() { let mut j = i + 1; while j < s.len() {
        if matches!((s[i].count, s[j].count), (Count::Many, Count::Many)) && same(s[i].target, s[j].target) { return false } j += 1; } i += 1; }
    true
}
