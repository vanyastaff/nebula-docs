//! Written by judge 2 of the final; copied unchanged.
//! A stand-in for a blocking AMQP SDK. A channel is not `Sync`. Delivery tags count from 1 in EACH channel: a tag of another channel means another message.
//! An ack with a tag this channel never gave out closes the channel (406). A channel that ends puts its unacked messages back.
use std::{cell::Cell, collections::BTreeMap, sync::Mutex};
#[derive(Debug)] pub enum Error { Io(String), Closed(String), Login(String) }
#[derive(Clone, Debug)] pub struct Message { pub id: String, pub body: String }
#[derive(Default)] pub struct Broker { pub ready: Vec<Message>, pub unacked: BTreeMap<(u64, u64), Message>, pub acked: Vec<String>, pub log: Vec<String>, pub lose: bool, next: u64 }
static BROKERS: Mutex<BTreeMap<String, Broker>> = Mutex::new(BTreeMap::new());
pub fn broker<R>(host: &str, f: impl FnOnce(&mut Broker) -> R) -> R { f(BROKERS.lock().unwrap_or_else(|p| p.into_inner()).entry(host.into()).or_default()) }
pub struct Channel { host: String, pub number: u64, tag: Cell<u64>, open: Cell<bool> }
impl Channel {
    pub fn open(host: &str, user: &str, password: &str) -> Result<Channel, Error> { if password == "bad" { return Err(Error::Login("ACCESS_REFUSED".into())) }
        let number = broker(host, |b| { b.next += 1; b.log.push(format!("open {} by {user}", b.next)); b.next }); Ok(Channel { host: host.into(), number, tag: Cell::new(0), open: Cell::new(true) }) }
    pub fn get(&self, _queue: &str) -> Result<Option<(u64, Message)>, Error> { self.live()?; Ok(broker(&self.host, |b| { if b.ready.is_empty() { return None } let m = b.ready.remove(0); self.tag.set(self.tag.get() + 1); b.unacked.insert((self.number, self.tag.get()), m.clone()); Some((self.tag.get(), m)) })) }
    /// Acks this tag and all before it.
    pub fn ack(&self, tag: u64) -> Result<(), Error> { self.live()?; if tag == 0 || tag > self.tag.get() { self.close(); return Err(Error::Closed(format!("406 PRECONDITION_FAILED - unknown delivery tag {tag}"))) }
        broker(&self.host, |b| { b.log.push(format!("ack {tag} on {}", self.number)); let l: Vec<_> = b.unacked.keys().filter(|k| k.0 == self.number && k.1 <= tag).copied().collect(); for k in l { let m = b.unacked.remove(&k).unwrap(); b.acked.push(m.id) } if std::mem::take(&mut b.lose) { Err(Error::Io("reset".into())) } else { Ok(()) } }) }
    pub fn close(&self) { self.open.set(false); broker(&self.host, |b| { let l: Vec<_> = b.unacked.keys().filter(|k| k.0 == self.number).copied().collect(); for k in l { let m = b.unacked.remove(&k).unwrap(); b.ready.push(m) } }) }
    fn live(&self) -> Result<(), Error> { if self.open.get() { Ok(()) } else { Err(Error::Closed("channel is closed".into())) } }
}
impl Drop for Channel { fn drop(&mut self) { if self.open.get() { self.close() } } }
