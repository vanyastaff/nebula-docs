//! Option lists. A loader names the needs and the neighbour fields it reads; both are checked against its component at admission.
use crate::{BoxFut, Bound, Fault, Form, Json, Needs, Shape, Slot, bad};
use std::{future::Future, marker::PhantomData};
/// The loader sees bound needs, but no operation book: a call that changes something is refused.
pub trait Options: Send + Sync + 'static { type Needs: Needs; type Seen: Form;
    fn list(seen: Self::Seen, needs: &Self::Needs) -> impl Future<Output = Result<Vec<String>, Fault>> + Send; }
/// A text field whose values come from `O`. (In the real schema crate: `#[property(options = Tables)] table: String`.)
pub struct OneOf<O>(pub String, PhantomData<fn() -> O>);
impl<O> OneOf<O> { pub fn new(s: &str) -> Self { Self(s.into(), PhantomData) } }
impl<O> Clone for OneOf<O> { fn clone(&self) -> Self { Self::new(&self.0) } }
impl<O> PartialEq for OneOf<O> { fn eq(&self, o: &Self) -> bool { self.0 == o.0 } }
impl<O> std::fmt::Debug for OneOf<O> { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{:?}", self.0) } }
impl<O: Options> Form for OneOf<O> {
    fn shape() -> Shape { Shape::Text } fn read(j: &Json) -> Result<Self, Fault> { String::read(j).map(|s| Self::new(&s)) } fn write(&self) -> Json { Json::Str(self.0.clone()) }
    fn loaders(at: &str, out: &mut Vec<Loader>) { out.push(Loader { at: at.into(), slots: <O::Needs as Needs>::SLOTS, seen: O::Seen::shape(), list: list::<O> }) }
}
type List = for<'a> fn(&'a Json, &'a Bound) -> BoxFut<'a, Result<Vec<String>, Fault>>;
#[derive(Clone)] pub struct Loader { pub at: String, pub slots: &'static [Slot], pub seen: Shape, pub list: List }
impl std::fmt::Debug for Loader { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.at) } }
fn list<'a, O: Options>(form: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<Vec<String>, Fault>> { Box::pin(async move { O::list(O::Seen::read(form)?, &<O::Needs as Needs>::take(bound)?).await }) }
impl Loader {
    /// (The prototype looks for neighbours at the top of the form only.)
    pub fn check(&self, key: &str, form: &Shape, slots: &[Slot]) -> Result<(), Fault> {
        for s in self.slots { if !slots.iter().any(|o| o.name == s.name && o.of == s.of && o.count == s.count) { return bad(format!("{key}: the options of `{}` need `{}`, which the component does not declare that way", self.at, s.name)) } }
        if let (Shape::Record(seen), Shape::Record(all)) = (&self.seen, form) { for (n, s) in seen { if !all.iter().any(|(m, t)| m == n && t == s) { return bad(format!("{key}: the options of `{}` read `{n}`, which the form does not have", self.at)) } } }
        Ok(())
    }
}
