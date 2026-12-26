//! A secret that is kept has an id of its own and is bound to its place. The document says `{"held": "<id>"}` where the text stood, so the
//! id goes with its row. (The id is from entrant C, "not at another address" from B, "from where" from D; the in-place marker is new.)
use crate::node::Secret;
use serde_json::Value;
use std::{collections::{BTreeMap, BTreeSet}, hash::{BuildHasher, Hasher}};

/// The secrets of *one* stored thing: a node, a connection. All versions of its document share it.
#[derive(Debug, Clone, Default)]
pub struct Vault { pub(crate) held: BTreeMap<String, Held> }
#[derive(Debug, Clone)]
pub(crate) struct Held { /** more than one: an expression will choose the arm */ places: BTreeSet<String>, /** the neighbours it was given for (`given_for`) */ pub given: Option<Value>, pub secret: Secret }
pub(crate) static EMPTY: Vault = Vault { held: BTreeMap::new() };
/// What the walk took out of a draft. Without an `id` it stood where no secret belongs (a misspelt key): nothing in the draft points to it.
#[derive(Debug, Clone)]
pub struct Taken { pub at: String, pub id: Option<String>, /** what the form calls the place, in each arm that can hold */ pub places: BTreeSet<String>, /** the neighbours it was given for */ pub given: Option<Value>, pub secret: Secret }
impl Vault {
    pub fn keep(&mut self, taken: Vec<Taken>) { for t in taken { if let Some(id) = t.id { self.held.insert(id, Held { places: t.places, given: t.given, secret: t.secret }); } } }
    /// After an upgrade: a secret whose field moved may stand at its new place too, if it was at its right place before.
    pub fn moved(&mut self, changes: &[crate::Change]) { for c in changes { if let crate::Change::Held { id, from, to } = c && let Some(h) = self.held.get_mut(id) && h.places.contains(from) { h.places.insert(to.clone()); } } }
    /// Somebody else has seen it: no document opens it any more, whatever version. (`revoke` and `sweep`: entrant B.)
    pub fn revoke(&mut self, id: &str) -> bool { self.held.remove(id).is_some() }
    /// Drop what none of the kept versions names.
    pub fn sweep(&mut self, documents: &[&Value]) { let mut ids = BTreeSet::new(); for d in documents { markers(d, &mut ids) } self.held.retain(|id, _| ids.contains(id)) }
    pub(crate) fn open(&self, id: &str, place: &str) -> Result<&Held, &'static str> { let h = self.held.get(id).ok_or("secret_unknown")?; if h.places.contains(place) { Ok(h) } else { Err("secret_elsewhere") } }
    pub fn len(&self) -> usize { self.held.len() }
    pub fn is_empty(&self) -> bool { self.held.is_empty() }
}
pub(crate) fn held(v: &Value) -> Option<&str> { v.as_object().filter(|m| m.len() == 1)?.get("held")?.as_str() }
fn markers(v: &Value, out: &mut BTreeSet<String>) { if let Some(id) = held(v) { out.insert(id.into()); return } match v { Value::Array(l) => l.iter().for_each(|v| markers(v, out)), Value::Object(m) => m.values().for_each(|v| markers(v, out)), _ => {} } }
/// 128 random bits. The id is no key: it opens only in its own vault and at its own place.
pub(crate) fn fresh_id() -> String { let r = || std::hash::RandomState::new().build_hasher().finish(); format!("{:016x}{:016x}", r(), r()) }
/// What the form calls the place of a secret: `/receivers/*/target/hook/sign`. Only the walk can say it, never the JSON. A row may move, a field may
/// not, a password of one arm is no password of another, and the key of a dictionary (a host, say) belongs to the place.
pub(crate) type Places = BTreeSet<String>;
