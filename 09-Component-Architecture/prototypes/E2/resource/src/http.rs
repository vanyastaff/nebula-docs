//! The HTTP client the sdk gives to every plugin, and its requests. They work on any resource whose live thing is `Http`; no plugin writes them again.
use crate::{Callable, Inside, Operation, does, net};
use component::{Fault, Form, Json, On, Shape, form};
use credential::{HttpAuth, Reveal, Signing};
use std::marker::PhantomData;
pub struct Http { pub base: String, pub login: Option<On<dyn HttpAuth>>, pub key_header: String }
impl Http {
    fn line(&self, method: &str, path: &str, body: &Json) -> Result<String, Fault> {
        let mut head = vec![];
        if let Some(login) = &self.login { login.now()?.sign(&Signing { method, host: &self.base, path, key_header: &self.key_header }, &mut head) }
        Ok(format!("{method} {path}{} {head:?}", if *body == Json::Null { String::new() } else { format!(" {body}") })) }
}
form! { struct Asked { path: String, body: Json } }
macro_rules! requests { ($($(#[$m:meta])* $n:ident $method:literal $does:ident $via:ident;)*) => { $(
    $(#[$m])* pub struct $n<O = Json> { pub path: String, pub body: Json, _o: PhantomData<fn() -> O> }
    impl<O> $n<O> { pub fn to(path: impl Into<String>) -> Self { Self { path: path.into(), body: Json::Null, _o: PhantomData } } pub fn body(mut self, b: Json) -> Self { self.body = b; self } }
    impl<O> Clone for $n<O> { fn clone(&self) -> Self { Self::to(self.path.clone()).body(self.body.clone()) } }
    impl<O: 'static> Form for $n<O> { fn shape() -> Shape { Asked::shape() } fn read(j: &Json) -> Result<Self, Fault> { let a = Asked::read(j)?; Ok(Self::to(a.path).body(a.body)) } fn write(&self) -> Json { Asked { path: self.path.clone(), body: self.body.clone() }.write() } }
    impl<T: Callable<Live = Http>, O: Form> Operation<T> for $n<O> { type Does = does::$does; type Output = O; const KEY: &'static str = concat!("http.", $method);
        async fn send(&self, http: &Http, cx: &Inside<does::$does>) -> Result<Json, crate::Miss> { let mut line = http.line($method, &self.path, &self.body)?; if matches!(<does::$does as crate::Does>::EFFECT, crate::Effect::Idempotent) { line += &format!(" once={}", cx.once()) } net::$via(cx, &http.base, line) } }
)* } }
requests! {
    /** Kept: a second life sees the same answer and takes the same branch. */ Get "GET" RecordedRead look;
    Put "PUT" Idempotent call; Delete "DELETE" Idempotent call;
    /** A service that knows no idempotency key: after a lost answer a person decides. */ Post "POST" Write call; Patch "PATCH" Write call;
    /** The same request with an `Idempotency-Key`, for services that honour it. */ PostOnce "POST" Idempotent call;
}
