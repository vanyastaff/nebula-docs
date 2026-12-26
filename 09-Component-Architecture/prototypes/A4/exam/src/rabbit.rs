//! RabbitMQ over a blocking SDK. A delivery tag means something only on the channel that gave it out.
use amqp::{Channel, Error};
use nb_sdk::*;
use plug_http::BasicAuth;
use std::sync::Mutex;

#[derive(Form)]
pub struct Pull { queue: String, max: u32 }
#[derive(Form)]
pub struct Message { id: String, body: String }
#[derive(Form)]
pub struct Pulled { messages: Vec<Message>, channel: u64, last: u64 }
#[derive(Form)]
pub struct Ack { channel: u64, last: u64 }
impl Ask for Pull { type Answer = Pulled; }
impl Ask for Ack { type Answer = (); }
impl Event for Message { fn once(&self) -> String { self.id.clone() } }

fn miss(e: Error) -> Miss {
    match e { Error::Io(t) => Miss::Unknown(t), Error::Closed(t) | Error::Login(t) => Miss::Refused(t) }
}
pub struct Broker { host: String, login: On<BasicAuth> }
impl Target for Broker {
    type Wire = Amqp;
    fn place(&self) -> String { self.host.clone() }
}
pub struct Amqp;
impl Wire for Amqp {
    const KEY: &'static str = "amqp";
    type Target = Broker;
    type Client = Mutex<Channel>;
    type Read = Pull;
    type Write = Ack;
    type Keyed = NoKey<()>;
    async fn open(to: Broker, pass: &Pass) -> Result<Mutex<Channel>> {
        let (user, password) = to.login.now(&to.host, pass)?.pair(pass);
        Channel::open(&to.host, &user, &password).map(Mutex::new).map_err(|e| Fault::new(Why::Later, format!("{e:?}")))
    }
    async fn read(c: &Mutex<Channel>, ask: Pull, _: &Pass) -> Result<Pulled, Miss> {
        let c = c.lock().unwrap_or_else(|p| p.into_inner());
        let mut got = Pulled { messages: vec![], channel: c.number, last: 0 };
        while got.messages.len() < ask.max as usize && let Some((tag, m)) = c.get(&ask.queue).map_err(miss)? {
            got.messages.push(Message { id: m.id, body: m.body });
            got.last = tag;
        }
        Ok(got)
    }
    async fn write(c: &Mutex<Channel>, ask: Put<Amqp>, _: &Pass) -> Result<(), Miss> {
        let c = c.lock().unwrap_or_else(|p| p.into_inner());
        match ask {
            Put::Keyed(k, _) => k.never(),
            // the channel is gone: the broker has put the messages back and gives them out again; their ids are known
            Put::Write(a) if a.channel != c.number || a.last == 0 => Ok(()),
            Put::Write(a) => c.ack(a.last).map_err(miss),
        }
    }
    fn shut(c: &Mutex<Channel>) { c.lock().unwrap_or_else(|p| p.into_inner()).close() }
}
/// A RabbitMQ server.
#[connection("rabbit.server", "RabbitMQ")]
pub fn Rabbit(host: String, login: On<BasicAuth>) -> Result<Broker> { Ok(Broker { host, login }) }

#[verbs]
impl Queues for On<Rabbit> {
    /// Starts a run for each message. The server hears "done" only after the runs are stored.
    #[verb("on_message", "On message")]
    async fn on_message(&self, queue: String, batch: u32, since: Since<u64>) -> Result<Feed<Message, u64>> {
        let got = self.read(Pull { queue, max: batch }).await?;
        Ok(since.feed(got.messages, got.last).ack(self, Ack { channel: got.channel, last: got.last }))
    }
}
plugin! { key: "rabbit", lock: "locks/rabbit.lock", actions: [Queues for Rabbit], connections: [Rabbit] }
