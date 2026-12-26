use sdk::*;
use std::{collections::HashMap, sync::Mutex};
#[component(Resource, key = "memory.table", name = "Memory", about = "A table in memory", config = ())]
pub struct Memory;
type Table = Mutex<HashMap<String, Json>>;
impl Resource for Memory {
    type Live = Table;
    async fn open(_: &(), _: &(), _: &Inside) -> Result<Table, Fault> {
        Ok(Table::default())
    }
}
form! { #[component(Operation, on = Memory, name = "Look up", about = "Reads one row")] pub struct Look { key: String } }
impl Operation<Memory> for Look {
    type Does = does::Read;
    type Output = Json;
    const KEY: &'static str = "memory.lookup";
    async fn send(&self, t: &Table, _: &Inside) -> Result<Json, Miss> {
        Ok(t.lock().map_err(|_| Miss::NotSent("poisoned".into()))?.get(&self.key).cloned().unwrap_or_default())
    }
}
form! { #[component(Operation, on = Memory, name = "Keep", about = "Writes one row")] pub struct Keep { key: String, value: Json } }
impl Operation<Memory> for Keep {
    type Does = does::Idempotent;
    type Output = Json;
    const KEY: &'static str = "memory.write";
    async fn send(&self, t: &Table, _: &Inside<does::Idempotent>) -> Result<Json, Miss> {
        let mut table = t.lock().map_err(|_| Miss::NotSent("poisoned".into()))?;
        Ok(table.insert(self.key.clone(), self.value.clone()).unwrap_or_default())
    }
}
