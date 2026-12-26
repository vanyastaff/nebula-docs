//! Core. The credential kind, what a holder may do with one, and the ability most services need.
use component::{BoxFut, Bound, Component, Family, Fault, Form, Gives, Json, LiveSet, Miss, Needable, On, Rotation, Target, Thing, stored::Entry};
use std::{future::Future, marker::PhantomData, sync::Arc};
pub mod kind { pub struct Credential; }
impl component::Kind for kind::Credential { const NAME: &'static str = "credential"; }
impl Needable for kind::Credential { const FAMILY: Family = Family::Credential; }
#[diagnostic::on_unimplemented(message = "`{Self}` says it is a credential, but does not implement `Credential`")]
pub trait Credential: Component<Kind = kind::Credential> {
    /// What a holder sees (today's `Scheme`); never stored.
    type Live: Send + Sync + 'static;
    /// What is stored, encrypted (tokens, expiry).
    type State: Form;
    fn obtain(setup: &Self::Config, needs: &Self::Needs) -> impl Future<Output = Result<Self::State, Fault>> + Send;
    fn live(state: &Self::State) -> Self::Live;
    fn gives() -> Gives<Self::Live> { Gives::none() }
}
/// Where a provider sends a person back to, with a word that is used once. The engine makes both.
#[derive(Clone, Debug)] pub struct Back { pub url: String, pub state: String }
/// A credential that needs a person once (OAuth2). `State` is stored before anybody uses it; the engine calls `renew` before `until`.
pub trait SignIn: Credential {
    /// The page a person opens.
    fn ask(setup: &Self::Config, back: &Back) -> String;
    fn agreed(setup: &Self::Config, needs: &Self::Needs, back: &Back, code: &str) -> impl Future<Output = Result<Self::State, Miss>> + Send;
    /// `Refused`: the row closes and waits for the person. Anything else: the old value stays and the engine tries again.
    fn renew(setup: &Self::Config, needs: &Self::Needs, old: &Self::State) -> impl Future<Output = Result<Self::State, Miss>> + Send;
    fn until(state: &Self::State) -> Option<i64>;
}
/// What can be revealed to a holder: a credential type, or an ability of credentials.
pub trait Secret: Target { type Live: ?Sized + Send + Sync + 'static; }
impl<C: Credential> Secret for C { type Live = C::Live; }
pub trait Reveal<T: ?Sized + Secret> { fn now(&self) -> Result<Arc<T::Live>, Fault>; }
impl<T: ?Sized + Secret> Reveal<T> for On<T> { fn now(&self) -> Result<Arc<T::Live>, Fault> { Ok(self.peek::<T::Live>(&component::Grip::engine_crates_only())?.1) } }
/// `credential_ability!(dyn HttpAuth = "http.auth@1")`, in the crate that defines the trait.
#[macro_export] macro_rules! credential_ability { (dyn $t:ident = $k:literal) => {
    impl component::Target for dyn $t { const KEY: &'static str = $k; const FAMILY: component::Family = component::Family::Credential; const ABILITY: bool = true; }
    impl $crate::Secret for dyn $t { type Live = dyn $t; }
} }
/// What a sign-in is told about the request. `key_header` is a fact about the API ("a bare key goes into this header"), so it is a field of the API's own form;
/// a sign-in that has its own place ignores it.
pub struct Signing<'a> { pub method: &'a str, pub host: &'a str, pub path: &'a str, pub key_header: &'a str }
/// Puts a sign-in on one HTTP request.
pub trait HttpAuth: Send + Sync { fn sign(&self, to: &Signing<'_>, head: &mut Vec<(String, String)>); }
credential_ability!(dyn HttpAuth = "http.auth@1");
/// The engine's side of a credential type.
pub struct AsThing<C>(PhantomData<fn() -> C>);
impl<C> Default for AsThing<C> { fn default() -> Self { Self(PhantomData) } }
impl<C: Credential> Thing for AsThing<C> {
    fn entry(&self) -> Entry { component::stored::admit::<C>().unwrap_or_else(|e| unreachable!("admitted at registration: {e:?}")) }
    fn gives(&self) -> Vec<(&'static str, std::any::TypeId)> { C::gives().abilities() }
    fn open<'a>(&'a self, config: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<LiveSet, Fault>> { Box::pin(async move {
        let state = C::obtain(&C::Config::read(config)?, &component::gives::needs_of::<C>(bound)?).await?;
        Ok(C::gives().live_set(C::KEY, Arc::new(C::live(&state))))
    }) }
    fn rotated<'a>(&'a self, _: &'a LiveSet, _: &'a Bound, _: &'a str) -> BoxFut<'a, Result<Rotation, Fault>> { Box::pin(async { Ok(Rotation::Replace) }) }
    fn cut<'a>(&'a self, _: &'a LiveSet) -> BoxFut<'a, ()> { Box::pin(async {}) }
}
/// The engine's side of a sign-in.
pub enum Sign<'a> { Code(&'a Back, &'a str), Renew(&'a Json) }
pub struct Signed { pub state: Json, pub until: Option<i64>, pub live: LiveSet }
pub trait Door: Send + Sync { fn ask(&self, config: &Json, back: &Back) -> Result<String, Fault>; fn sign<'a>(&'a self, config: &'a Json, bound: &'a Bound, how: Sign<'a>) -> BoxFut<'a, Result<Signed, Miss>>; }
impl<C: SignIn> Door for AsThing<C> {
    fn ask(&self, config: &Json, back: &Back) -> Result<String, Fault> { Ok(C::ask(&C::Config::read(config)?, back)) }
    fn sign<'a>(&'a self, config: &'a Json, bound: &'a Bound, how: Sign<'a>) -> BoxFut<'a, Result<Signed, Miss>> { Box::pin(async move {
        let (setup, needs) = (C::Config::read(config)?, component::gives::needs_of::<C>(bound)?);
        let state = match how { Sign::Code(back, code) => C::agreed(&setup, &needs, back, code).await?, Sign::Renew(old) => C::renew(&setup, &needs, &C::State::read(old)?).await? };
        Ok(Signed { state: state.write(), until: C::until(&state), live: C::gives().live_set(C::KEY, Arc::new(C::live(&state))) })
    }) }
}
