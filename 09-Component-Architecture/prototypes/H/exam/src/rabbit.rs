//! RabbitMQ over a blocking SDK. A delivery tag means something only on the channel that gave it out.
use amqp::{Channel, Error};
use b::{nodes::BasicAuth, prelude::*};
use std::sync::{Mutex, MutexGuard, PoisonError};

type Line = Gate<Mutex<Channel>>;
fn on<'a, D: Unlocks>(line: &'a Line, pass: &'a Pass<D>) -> MutexGuard<'a, Channel> { line.raw(pass).lock().unwrap_or_else(PoisonError::into_inner) }
fn miss(e: Error) -> Miss {
    match e { Error::Io(t) => Miss::Unknown(t), Error::Closed(t) | Error::Login(t) => Miss::Refused(t) }
}
/// RabbitMQ
#[derive(Form)]
pub struct Rabbit { host: String, login: Use<BasicAuth> }
#[component("rabbit.server")]
impl Rabbit {
    async fn run(self, cx: Cx<Self>) -> Result<Open<Line>> {
        let login = self.login.now().await?;
        Ok(Open(Gate::new(Mutex::new(Channel::open(&self.host, &login.user, login.password.expose(&cx.opening())).map_err(miss)?))))
    }
}
#[derive(Data)]
pub struct Message { #[id] id: String, body: String }
#[derive(Data)]
pub struct Pulled { messages: Vec<Message>, channel: i64, last: i64 }
#[derive(Data)]
pub struct Pull { queue: String, max: i64 }
impl Operation for Pull {
    const KEY: &'static str = "rabbit.pull";
    type Live = Line;
    type Does = Claims;
    type Out = Pulled;
    async fn send(self, line: &Line, pass: &Pass<Claims>) -> Result<Answer<Pulled>, Miss> {
        let c = on(line, pass);
        let mut got = Pulled { messages: vec![], channel: c.number as i64, last: 0 };
        while (got.messages.len() as i64) < self.max && let Some((tag, m)) = c.get(&self.queue).map_err(miss)? {
            got.messages.push(Message { id: m.id, body: m.body });
            got.last = tag as i64;
        }
        Ok(Answer::of(got))
    }
}
#[derive(Data)]
pub struct Ack { channel: i64, last: i64 }
impl Operation for Ack {
    const KEY: &'static str = "rabbit.ack";
    type Live = Line;
    type Does = Same;
    type Out = ();
    async fn send(self, line: &Line, pass: &Pass<Same>) -> Result<Answer<()>, Miss> {
        let c = on(line, pass);
        // the channel is gone: the broker has put the messages back and gives them out again; their ids are known
        if self.channel != c.number as i64 { return Ok(Answer::of(())) }
        c.ack(self.last as u64).map(Answer::of).map_err(miss)
    }
}
/// On message
/// Starts a run for each message. The server hears "done" only after the runs are stored
#[derive(Form)]
pub struct OnMessage { rabbit: Use<Rabbit>, queue: String, batch: i64 }
#[component("rabbit.on_message")]
impl OnMessage {
    async fn run(self, cx: Cx<Self>, pull: May<Pull>, ack: May<Ack>) -> Result<Polled<Message, i64>> {
        let got = cx.send(pull, &self.rabbit, &Pull { queue: self.queue, max: self.batch }).await?;
        let ack = if got.messages.is_empty() { Later::nothing() } else { cx.later(&ack, &self.rabbit, &Ack { channel: got.channel, last: got.last })? };
        Ok(Polled::of(got.messages, got.last).ack(ack))
    }
}
