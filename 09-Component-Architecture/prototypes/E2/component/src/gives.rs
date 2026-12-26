//! What a resource or a credential can stand in for, as data on the type.
use crate::{BoxFut, Bound, Component, Fault, Json, Needs, Target};
use std::{any::{Any, TypeId}, collections::BTreeMap, sync::Arc};
type Erased = Arc<dyn Any + Send + Sync>;
pub struct Give<L> { ability: &'static str, of: TypeId, make: Box<dyn Fn(Arc<L>) -> Erased + Send + Sync> }
pub struct Gives<L>(Vec<Give<L>>);
impl<L: Send + Sync + 'static> Gives<L> {
    pub fn none() -> Self { Self(Vec::new()) }
    /// `.ability::<dyn HttpAuth>(|live| live)`: compiles only when the live type implements the ability.
    pub fn ability<A: ?Sized + Target + Send + Sync>(mut self, make: fn(Arc<L>) -> Arc<A>) -> Self { self.0.push(Give { ability: A::KEY, of: TypeId::of::<A>(), make: Box::new(move |l| Arc::new(make(l))) }); self }
    pub fn abilities(&self) -> Vec<(&'static str, TypeId)> { self.0.iter().map(|g| (g.ability, g.of)).collect() }
    /// The live thing under its own key and under every ability it gives.
    pub fn live_set(&self, own: &'static str, live: Arc<L>) -> LiveSet {
        let mut by_target: BTreeMap<&'static str, Erased> = self.0.iter().map(|g| (g.ability, (g.make)(live.clone()))).collect();
        by_target.insert(own, Arc::new(live)); LiveSet { by_target }
    }
}
pub struct LiveSet { pub by_target: BTreeMap<&'static str, Erased> }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Rotation { /** The live thing took the new value. */ Applied, /** Open a new one; calls that run keep the old one. */ Replace }
/// The engine's view of a resource or credential type.
pub trait Thing: Send + Sync {
    fn entry(&self) -> crate::stored::Entry;
    fn gives(&self) -> Vec<(&'static str, TypeId)>;
    fn open<'a>(&'a self, config: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<LiveSet, Fault>>;
    fn rotated<'a>(&'a self, live: &'a LiveSet, bound: &'a Bound, slot: &'a str) -> BoxFut<'a, Result<Rotation, Fault>>;
    /// Revoked: drop every physical connection now, also under calls that run.
    fn cut<'a>(&'a self, live: &'a LiveSet) -> BoxFut<'a, ()>;
}
pub fn needs_of<C: Component>(bound: &Bound) -> Result<C::Needs, Fault> { <C::Needs as Needs>::take(bound) }
