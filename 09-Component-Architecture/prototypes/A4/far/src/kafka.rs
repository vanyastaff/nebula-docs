//! N17. A consumer group behind the ordinary `Wire`. The member lives in the client; a pull is a read, an ack is a write.
use crate::fake;
use nb_sdk::*;

#[derive(Form, Clone, Debug, PartialEq)] pub struct Place { pub partition: u32, pub next: u64 }
/// Joins the group if it has not, and long-polls the partitions this member has *now*, each from the later of our mark and the broker's.
#[derive(Form)] pub struct Pull { topic: String, group: String, from: Vec<Place>, max: u32, wait_ms: u32 }
#[derive(Form)] pub enum Say { Produce { topic: String, key: String, value: String }, Commit { group: String, generation: u32, at: Vec<Place> } }
#[derive(Form)] pub struct Pulled { messages: Vec<Message>, at: Vec<Place>, generation: u32 }
#[derive(Form, Debug)] pub struct Message { pub topic: String, pub partition: u32, pub offset: u64, pub value: String }
impl Ask for Pull { type Answer = Pulled; }
impl Ask for Say { type Answer = (); }
impl Event for Message { fn once(&self) -> String { format!("{}/{}/{}", self.topic, self.partition, self.offset) } }

pub struct Log; pub struct Brokers { at: String } pub struct Member { at: String, id: String }
impl Target for Brokers { type Wire = Log; fn place(&self) -> String { self.at.clone() } }
impl Wire for Log {
    const KEY: &'static str = "kafka";
    type Target = Brokers; type Client = Member; type Read = Pull; type Write = Say; type Keyed = NoKey<()>;
    async fn open(to: Brokers, _: &Pass) -> Result<Member> { Ok(Member { at: to.at, id: fake::member_id() }) }            // heartbeats run in the client from here on
    async fn read(c: &Member, p: Pull, _: &Pass) -> Result<Pulled, Miss> { Ok(fake::broker(&c.at, |b| {
        b.join(&c.id);
        let (mut at, mut messages) = (p.from.clone(), vec![]);
        for part in b.mine(&c.id) {
            let from = p.from.iter().find(|x| x.partition == part).map_or(0, |x| x.next).max(b.committed.get(&part).copied().unwrap_or(0));
            let new = b.parts[part as usize].iter().enumerate().skip(from as usize).take(p.max as usize);
            messages.extend(new.map(|(o, v)| Message { topic: p.topic.clone(), partition: part, offset: o as u64, value: v.clone() }));
            let next = messages.iter().filter(|m| m.partition == part).map(|m| m.offset + 1).max().unwrap_or(from);
            at.retain(|x| x.partition != part); at.push(Place { partition: part, next });
        }
        Pulled { messages, at, generation: b.generation }
    })) }
    async fn write(c: &Member, ask: Put<Log>, _: &Pass) -> Result<(), Miss> { fake::broker(&c.at, |b| match ask {
        Put::Write(Say::Commit { generation, at, .. }) => { let mine = b.mine(&c.id); b.commit(generation, &at.iter().filter(|x| mine.contains(&x.partition)).map(|x| (x.partition, x.next)).collect::<Vec<_>>()).map_err(Miss::Refused) }
        Put::Write(Say::Produce { value, .. }) => { b.parts[0].push(value); Ok(()) }
        Put::Keyed(k, _) => k.never() }) }
    fn shut(c: &Member) { fake::broker(&c.at, |b| b.leave(&c.id)) }
}
/// A Kafka cluster.
#[connection("kafka.cluster", "Kafka")] pub fn Kafka(brokers: String) -> Result<Brokers> { Ok(Brokers { at: brokers }) }
#[verbs]
impl Topics for On<Kafka> {
    /// Starts a run for each message. The broker hears "done" only after the runs are stored.
    #[verb("on_message", "On message")]
    async fn on_message(&self, topic: String, group: String, batch: u32, since: Since<Vec<Place>>) -> Result<Feed<Message, Vec<Place>>> {
        let from = since.mark().cloned().unwrap_or_default();
        let got = self.read(Pull { topic, group: group.clone(), from, max: batch, wait_ms: 30_000 }).await?;
        Ok(since.feed(got.messages, got.at.clone()).ack(self, Say::Commit { group, generation: got.generation, at: got.at }))
    }
}
