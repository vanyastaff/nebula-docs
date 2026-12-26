use nb_sdk::*;
use std::{collections::HashMap, sync::Mutex};

pub struct Mem;
#[derive(Form)]
pub struct Look {
    key: String,
}
#[derive(Form)]
pub struct Store {
    key: String,
    value: Json,
}
impl Ask for Look {
    type Answer = Json;
}
impl Ask for Store {
    type Answer = Json;
}
pub struct MemTarget;
impl Target for MemTarget {
    type Wire = Mem;
    fn place(&self) -> String {
        "memory".into()
    }
}
impl Wire for Mem {
    const KEY: &'static str = "memory";
    type Target = MemTarget;
    type Client = Mutex<HashMap<String, Json>>;
    type Read = Look;
    type Write = Store;
    type Keyed = NoKey<Json>;
    async fn open(_: MemTarget, _: &Pass) -> Result<Self::Client> {
        Ok(Mutex::default())
    }
    async fn read(m: &Self::Client, ask: Look, _: &Pass) -> Result<Json, Miss> {
        Ok(m.lock().map_err(|_| Miss::Refused("poisoned".into()))?.get(&ask.key).cloned().unwrap_or_default())
    }
    async fn write(m: &Self::Client, ask: Put<Mem>, _: &Pass) -> Result<Json, Miss> {
        match ask {
            Put::Write(k) => Ok(m.lock().map_err(|_| Miss::Refused("poisoned".into()))?.insert(k.key, k.value).unwrap_or_default()),
            Put::Keyed(k, _) => k.never(),
        }
    }
    fn shut(_: &Self::Client) {}
}
/// A table in memory.
#[connection("memory", "Memory")]
pub fn Memory() -> Result<MemTarget> {
    Ok(MemTarget)
}
#[verbs]
impl Cells for On<Memory> {
    /// Reads one row.
    #[verb("lookup", "Look up")]
    async fn lookup(&self, key: String) -> Result<Json> {
        self.read(Look { key }).await
    }
    /// Writes one row.
    #[verb("keep", "Keep")]
    async fn keep(&self, key: String, value: Json, write: Step<Again>) -> Result<Json> {
        self.send(write, Store { key, value }).await
    }
}
