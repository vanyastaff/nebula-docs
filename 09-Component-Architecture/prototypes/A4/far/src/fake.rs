//! Not part of the count: a broker with consumer groups, an SDK that owns its transport and takes keys once, a browser.
use std::{collections::{BTreeMap, BTreeSet}, future::poll_fn, sync::{Mutex, MutexGuard, atomic::{AtomicBool, AtomicU32, Ordering::SeqCst}}, task::Poll};
fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> { m.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }

/// One topic and one group per address.
#[derive(Default, Debug)] pub struct Broker { pub parts: Vec<Vec<String>>, pub generation: u32, pub members: Vec<String>, pub committed: BTreeMap<u32, u64>, pub log: Vec<String> }
static BROKERS: Mutex<BTreeMap<String, Broker>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU32 = AtomicU32::new(1);
pub fn member_id() -> String { format!("m{}", NEXT.fetch_add(1, SeqCst)) }
pub fn broker<R>(at: &str, f: impl FnOnce(&mut Broker) -> R) -> R { f(lock(&BROKERS).entry(at.into()).or_default()) }
impl Broker {
    /// A new member means a rebalance: a new generation, and the partitions are dealt again.
    pub fn join(&mut self, m: &str) { if !self.members.iter().any(|x| x == m) { self.members.push(m.into()); self.generation += 1; self.log.push(format!("generation {}: {} members", self.generation, self.members.len())) } }
    pub fn leave(&mut self, m: &str) { let n = self.members.len(); self.members.retain(|x| x != m); if self.members.len() < n { self.generation += 1; self.log.push(format!("generation {}: {} members", self.generation, self.members.len())) } }
    pub fn mine(&self, m: &str) -> Vec<u32> { let Some(i) = self.members.iter().position(|x| x == m) else { return vec![] }; (0..self.parts.len()).filter(|p| p % self.members.len() == i).map(|p| p as u32).collect() }
    pub fn commit(&mut self, generation: u32, at: &[(u32, u64)]) -> Result<(), String> {
        if generation != self.generation { self.log.push(format!("ack of generation {generation} refused")); return Err(format!("ILLEGAL_GENERATION: {generation}, now {}", self.generation)) }
        for (p, o) in at { self.committed.insert(*p, *o); } Ok(()) }
}

pub struct S3Client { bucket: String, key: String, closed: AtomicBool }
#[derive(Debug)] pub enum SdkError { Timeout, Service(String) }
#[derive(Default, Debug)] pub struct Store { pub open: BTreeMap<String, BTreeMap<u32, u64>>, pub objects: BTreeMap<String, u64>, pub log: Vec<String>, pub slow: bool, pub lose: bool, pub bad: Option<u32>, pub sent: u64, pub biggest_buffer: usize, made: u32 }
static STORES: Mutex<BTreeMap<String, Store>> = Mutex::new(BTreeMap::new());
pub fn store<R>(bucket: &str, f: impl FnOnce(&mut Store) -> R) -> R { f(lock(&STORES).entry(bucket.into()).or_default()) }
impl S3Client {
    pub async fn connect(bucket: &str, key: &str, _secret: &str) -> Result<S3Client, SdkError> { Ok(S3Client { bucket: bucket.into(), key: key.into(), closed: AtomicBool::new(false) }) }
    /// One of the three hundred operations that the owner of the wire did not write down.
    pub async fn copy_object(&self, from: &str, to: &str) -> Result<String, SdkError> { self.at(format!("copy {from} {to}"), |s| { let len = s.objects.get(from).copied().ok_or(SdkError::Service("NoSuchKey".into()))?; s.objects.insert(to.into(), len); if std::mem::take(&mut s.lose) { return Err(SdkError::Timeout) } Ok(format!("etag-{to}")) }) }
    pub async fn head_object(&self, name: &str) -> Result<u64, SdkError> { store(&self.bucket, |s| s.objects.get(name).copied()).ok_or(SdkError::Service("NoSuchKey".into())) }
    /// Aborts every connection, also those in use.
    pub fn close(&self) { self.closed.store(true, SeqCst) }
    fn at<R>(&self, what: String, f: impl FnOnce(&mut Store) -> R) -> R { store(&self.bucket, |s| { s.log.push(format!("{what} by {}", self.key)); f(s) }) }
    async fn line(&self) -> Result<(), SdkError> { poll_fn(|_| if self.closed.load(SeqCst) { Poll::Ready(Err(SdkError::Timeout)) } else if store(&self.bucket, |s| s.slow) { Poll::Pending } else { Poll::Ready(Ok(())) }).await }
    pub async fn create_multipart_upload(&self, name: &str) -> Result<String, SdkError> { Ok(self.at(format!("create {name}"), |s| { s.made += 1; let id = format!("up{}", s.made); s.open.insert(id.clone(), BTreeMap::new()); id })) }
    pub async fn upload_part(&self, id: &str, n: u32, mut next: impl FnMut(&mut [u8]) -> Result<usize, String> + Send) -> Result<String, SdkError> {
        self.at(format!("part {n}"), |_| ()); self.line().await?;
        let (mut buffer, mut len) = (vec![0u8; 1 << 20], 0u64);
        loop { let k = next(&mut buffer).map_err(SdkError::Service)?; if k == 0 { break } len += k as u64 }
        store(&self.bucket, |s| { s.sent += len; s.biggest_buffer = s.biggest_buffer.max(buffer.len()); if s.bad == Some(n) { return Err(SdkError::Service("BadDigest".into())) }
            s.open.get_mut(id).ok_or(SdkError::Service("NoSuchUpload".into()))?.insert(n, len); Ok(format!("etag{n}")) })
    }
    pub async fn complete_multipart_upload(&self, id: &str, name: &str) -> Result<(), SdkError> { self.at("complete".into(), |s| { let len = s.open.remove(id).ok_or(SdkError::Service("NoSuchUpload".into()))?.values().sum(); s.objects.insert(name.into(), len); Ok(()) }) }
    pub async fn abort_multipart_upload(&self, id: &str) -> Result<(), SdkError> { self.at("abort".into(), |s| { s.open.remove(id); Ok(()) }) }
    pub async fn get_object(&self, name: &str, mut put: impl FnMut(&[u8]) -> Result<(), String> + Send) -> Result<(), SdkError> { let mut left = store(&self.bucket, |s| s.objects.get(name).copied()).ok_or(SdkError::Service("NoSuchKey".into()))?;
        let piece = vec![7u8; 1 << 20]; while left > 0 { let k = left.min(1 << 20); put(&piece[..k as usize]).map_err(SdkError::Service)?; left -= k } Ok(()) }
}

/// Every address is a shop: `click #buy` buys, and nothing takes that back.
pub static SHOP: Mutex<BTreeMap<String, Vec<String>>> = Mutex::new(BTreeMap::new());
pub fn shop(at: &str) -> Vec<String> { lock(&SHOP).get(at).cloned().unwrap_or_default() }
#[derive(Default)] pub struct Tab { pub url: String, pub fields: BTreeMap<String, String>, pub clicks: BTreeSet<String> }
impl Tab {
    pub fn cdp(&mut self, farm: &str, method: &str, p: &dyn Fn(&str) -> String) -> Result<String, String> {
        if method != "navigate" && self.url.is_empty() { return Err("no page".into()) }
        lock(&SHOP).entry(farm.into()).or_default().push(format!("{method} {}", p("selector")).trim().into());
        match method { "navigate" => self.url = p("url"), "type" => { self.fields.insert(p("selector"), p("text")); } "click" => { self.clicks.insert(p("selector")); }
            "text" => return Ok(if self.clicks.contains("#buy") { "Thank you, ann".into() } else { self.fields.get(&p("selector")).cloned().unwrap_or_default() }), _ => {} }
        Ok(String::new())
    }
}
