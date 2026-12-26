//! A canary: write, ask a person, promote or roll back with the id that came back.
use b::{nodes::Api, prelude::*};

#[derive(Data)]
pub struct Deploy { id: String }
#[derive(Data)]
pub struct Go { pub promote: bool }

#[derive(Write)]
#[http(POST "/deploys", keyed, gives = Deploy)]
pub struct Start { image: String, weight: i64 }
#[derive(Write)]
#[http(PUT "/deploys/{id}", same)]
pub struct Promote { id: String, weight: i64 }
#[derive(Write)]
#[http(DELETE "/deploys/{id}", same)]
pub struct RollBack { id: String }

/// Try a release on a few users
/// Rolled back when nobody says yes within an hour, and when the run is cancelled
#[derive(Form)]
pub struct Canary { on: Use<Api>, image: String }
#[component("deploy.canary")]
impl Canary {
    async fn run(self, cx: Cx<Self>, start: May<Start>, promote: May<Promote>, back: May<RollBack>) -> Result<Wait<Go, String>> {
        let id = cx.send(start, &self.on, &Start { image: self.image, weight: 10 }).await?.id;
        let undo = RollBack { id: id.clone() };
        let open = cx.hold(cx.later(&back, &self.on, &undo)?);
        let said = cx.ask("Promote?").within(3600).await?;
        if said.as_ref().is_some_and(|go| go.promote) {
            cx.send(promote, &self.on, &Promote { id, weight: 100 }).await?;
            open.closed();
            return Ok(Wait::done("promoted".into()));
        }
        cx.send(back, &self.on, &undo).await?;
        Ok(Wait::done(if said.is_some() { "rolled back" } else { "rolled back: nobody answered" }.into()))
    }
}
