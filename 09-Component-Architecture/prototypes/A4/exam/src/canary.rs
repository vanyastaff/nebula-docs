//! Canary: release to a few, ask a person, promote or roll back. No, a cancel and an hour of silence roll back.
use nb_sdk::*;
use plug_http::{HttpApi, HttpWrite, delete, path, post, put};

#[derive(Form)]
pub struct Canary { id: String }
impl Ends for Canary {
    type On = HttpApi;
    fn end(&self) -> HttpWrite { delete(path!("/deploys/{self.id}")) }
}
#[derive(Form)]
pub struct Go { promote: bool }

#[verbs]
impl Releases for On<HttpApi> {
    /// Gives a release to a few users and asks a person before all get it.
    #[verb("canary", "Try a release on a few users")]
    async fn canary(&self, image: String, start: Step<Once>, open: Hold<Canary>, person: AnswerAt<Go>, now: Now, promote: Step<Again>) -> Result<Asks<Go, String>> {
        let body = Json::map([("image", image.write()), ("weight", 10u64.write())]);
        let made = self.send(start, post("/deploys").json(body).once_in("Idempotency-Key")).await?.json()?;
        let canary = self.keep(open, made)?;
        if person.late() { return Ok(Asks::Done("rolled back: nobody answered".into())) }
        let Some(go) = person.said() else { return Ok(person.wait_until(now.0 + 3600)) };
        if !go.promote { return Ok(Asks::Done("rolled back".into())) }
        let all = Json::map([("weight", 100u64.write())]);
        self.send(promote, put(path!("/deploys/{canary.id}")).json(all)).await?;
        canary.closed()?;
        Ok(Asks::Done("promoted".into()))
    }
}
plugin! { key: "release", lock: "locks/release.lock", actions: [Releases for HttpApi] }
