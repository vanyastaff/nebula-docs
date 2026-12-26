//! The action of today as one more kind: a stand-in for `StatelessAction` of main, and what wraps it. It goes when the last of them has gone.
use crate::{Fault, form::{ComponentMetadata, Fut, Shape}, gate::{Class, Life, Miss, Rule}, json::Json, kind::*, store::Act};
use std::sync::Arc;

/// What an action of main looks like, cut to what matters here.
pub trait OldAction: Default + Send + Sync + 'static { const KEY: &'static str; const ABOUT: &'static str; fn execute(self, input: Json) -> Fut<'static, Result<Json, String>>; }
/// One old action as an entry. It has no form and no list of its writes, and the catalog says so. Its whole body is one row of the ledger: done, refused, or an unknown end.
/// Nobody knows what it does, so it is never run a second time without a person.
pub const fn old<A: OldAction>() -> ComponentDefinition {
    ComponentDefinition { key: A::KEY, sends: &[], pace: crate::kind::Pace::every(60), was: &[], version: 1, kind: "old", metadata: ComponentMetadata { name: A::KEY, about: A::ABOUT }, own: None, opens_login: "", care: crate::kind::Care::NONE, paste: "", shape: Shape::Value("any"), out: Shape::Value("any"), kept: Shape::Group(&[]), upgrades: &[], offers: Vec::new, offered: |_, _| None,
        phases: Phases::Once(|f, life: Arc<Life>| Box::pin(async move { let input = f.json()?; let act = Act { ask: None, ..Act::of(A::KEY.into(), "", A::KEY, 1, input.clone()) };
            life.write("body".into(), act, Rule { each: false, end: false, class: Class::Never }, &crate::ability::Cell::new("", Arc::new(())), Box::new(move |_| Box::pin(async move { A::default().execute(input).await.map_err(Miss::Refused) }))).await.map_err(|e: Fault| e) })) }
}
