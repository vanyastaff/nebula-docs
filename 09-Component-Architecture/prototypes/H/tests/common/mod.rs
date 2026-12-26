#![allow(dead_code, unused_imports, unused_macros)]
pub use b::{block_on, engine::*, json::Json, nodes::*, prelude::*, record::{Call as Doc, Chosen, Edit, By, Hop, Record, Source}, store::*, world};
pub use std::{collections::BTreeMap, sync::Arc};
pub fn j(t: &str) -> Json { Json::parse(t).unwrap_or_else(|e| panic!("{e}\n{t}")) }
pub fn doc(t: &str) -> Doc { Doc::parse(t).unwrap_or_else(|e| panic!("{e}\n{t}")) }
pub fn with(more: &[ComponentDefinition]) -> Vec<ComponentDefinition> { let mut c: Vec<ComponentDefinition> = CATALOG.iter().copied().filter(|e| !more.iter().any(|m| m.key == e.key)).collect(); c.extend_from_slice(more); c }
pub fn replies(host: &str, r: &[(&str, &str)]) { world::at(host, |s| for (k, v) in r { s.replies.entry(k.to_string()).or_default().push(j(v)) }) }
pub fn api(e: &Engine, id: &str, host: &str) { e.save(id, &format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"nobody":{{}}}}}}}}"#)) }
pub fn sql(e: &Engine, id: &str) { e.save(&format!("{id}_login"), r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"p"}}"#); e.save(id, &format!(r#"{{"use":"postgres.database","v":1,"data":{{"host":"{id}","login":null}},"sources":[{{"kind":"use","path":"/login","id":"{id}_login","of":"core.basic_auth"}}]}}"#)) }
pub fn why(e: &Engine, d: &Doc) -> Vec<String> { match e.bind(d, &BTreeMap::new()) { Err(r) => r.into_iter().map(|r| format!("{} {}", r.at, r.why)).collect(), Ok(_) => vec![] } }
pub fn go(e: &Engine, who: &str, d: &Doc, scope: &Json) -> Result<Ended, Fault> { if let Some(w) = why(e, d).first() { return Err(Fault::bad(w.clone())) } block_on(e.step(who, d, scope)) }
pub fn sent(host: &str) -> Vec<String> { world::log(host).into_iter().filter(|l| !l.starts_with("GET") && !l.starts_with("login") && !l.starts_with("saw") && !l.contains(" select ")).collect() }
pub fn inserts(host: &str) -> Vec<String> { world::log(host).into_iter().filter_map(|l| l.split(" into ").nth(1).map(|t| t.trim_end_matches(" []").to_string())).collect() }
pub fn uses(key: &str, v: u32, slot: &str, id: &str) -> String { format!(r#"{{"use":"{key}","v":{v},"data":{{"{slot}":null}},"sources":[{{"kind":"use","path":"/{slot}","id":"{id}","of":"http.api"}}]}}"#) }
pub fn agent(tools: &[(&str, &str, &str)]) -> Doc { doc(&format!(r#"{{"use":"ai.agent","v":1,"data":{{"model":null,"goal":"g","tools":null}},"sources":[{{"kind":"use","path":"/model","id":"m","of":"test.model"}},{{"kind":"rows","path":"/tools","rows":[{}]}}]}}"#,
    tools.iter().map(|(n, d, c)| format!(r#"{{"name":"{n}","data":{{{d}"call":null}},"sources":[{{"kind":"call","path":"/call","call":{c}}}]}}"#)).collect::<Vec<_>>().join(","))) }
pub fn model(e: &Engine, host: &str, says: &[&str]) { e.save("m", &format!(r#"{{"use":"test.model","v":1,"data":{{"host":"{host}"}}}}"#)); for s in says { replies(host, &[("chat", s)]) } }
pub fn post(path: &'static str, body: impl Into<Json>) -> Request<Keyed> { Request::new("POST", path, body) }
#[macro_export]
macro_rules! node { ($(#[$($m:tt)*])* $T:ident { $($f:tt)* }, $key:literal, $out:ty, |$me:ident, $cx:ident| $body:expr) => { #[derive(Form)] $(#[$($m)*])* pub struct $T { $($f)* }
    impl Component for $T { const KEY: &'static str = $key; type Gives = $out; async fn run(self, $cx: Cx<Self>) -> Result<$out, Fault> { let $me = self; $body } } } }
