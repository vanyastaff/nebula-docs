//! E11: 52 weeks of 700 lost writes. The dice, the mixes and their meaning are finalist B's, thrown at A by judge 1 (/tmp/final-one/A4/judge1); the third mix is judge 2's.
//! `lock`: the same weeks, but a build that renames a published step does not exist, because `contract.lock` stops it at rustc.
use nb_core::*; use nb_engine::*; use plug_http::{fake, Hit}; use std::{collections::BTreeMap, sync::{Arc, Mutex}};
macro_rules! build { ($m:ident, $v:literal, $up:path, $n:ident, $go:ident, [$($k:literal : $x:literal)?]) => { mod $m { use nb_sdk::*; use plug_http::*; #[allow(unused)] pub fn none() -> Upgrades { Upgrades::none() } #[allow(unused)] pub fn count() -> Upgrades { Upgrades::none().from(1).moved("/n", "/count") }
    fn body(n: u32) -> Json { #[allow(unused_mut)] let mut m = vec![("n", n.write())]; $(m.push(($k, Json::text($x)));)? Json::Map(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect()) }
    #[verbs] impl W for On<HttpApi> {
        #[verb("k", "K", version = $v, upgrades = $up)] async fn k(&self, $n: u32, $go: Step<Once>) -> Result<Json> { Ok(self.send($go, post("/w").json(body($n)).once_in("K")).await?.body) }
        #[verb("s", "S", version = $v, upgrades = $up)] async fn s(&self, $n: u32, $go: Step<Again>) -> Result<Json> { Ok(self.send($go, put("/w").json(body($n))).await?.body) }
        #[verb("w", "N", version = $v, upgrades = $up)] async fn w(&self, $n: u32, $go: Step<Write>) -> Result<Json> { Ok(self.send($go, post("/w").json(body($n))).await?.body) }
        #[verb("f", "F", version = $v, upgrades = $up)] async fn f(&self, $n: u32, $go: Step<Write>) -> Result<Json> { Ok(self.send($go, post("/w").json(body($n)).found_at(get("/w/1"))).await?.body) } }
    pub const P: Plugin = Plugin { key: "t", lock: "", verbs: &[<On<HttpApi> as W>::VERBS], things: &[] }; } } }
build!(same, 1, none, n, go, []); build!(more, 1, none, n, go, ["source": "nebula"]); build!(field, 2, count, count, go, []); build!(name, 1, none, n, go2, []);
fn reg(b: usize) -> Registry { let r = Registry::default().plug(plug_http::PLUGIN); match b { 0 => r.plug(same::P), 1 => r.plug(more::P), 2 => r.plug(field::P), 3 => r.plug(name::P), _ => r } }
fn j(s: &str) -> Json { Json::parse(s).unwrap() }
struct Dice(u64); impl Dice { fn of(&mut self, w: &[(usize, u64)]) -> usize { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; let mut n = self.0 % w.iter().map(|x| x.1).sum::<u64>(); for (i, p) in w { if n < *p { return *i } n -= p } unreachable!() } }
const BUILD: &[(usize, u64)] = &[(0, 87), (1, 6), (2, 4), (3, 2), (4, 1)]; const LOCKED: &[(usize, u64)] = &[(0, 89), (1, 6), (2, 4), (4, 1)]; const EDIT: &[(usize, u64)] = &[(0, 95), (1, 4), (2, 1)];
#[test] fn weeks() { for (lock, build, most) in [("no lock", BUILD, [97.0, 229.0, 270.0]), ("lock", LOCKED, [84.0, 219.0, 260.0])] { for ((mix, class), most) in [("B's mix", [(0, 60), (1, 25), (2, 10), (3, 5)]), ("many without keys", [(0, 35), (1, 25), (2, 30), (3, 10)]), ("judge 2, SQL", [(0, 25), (1, 35), (2, 35), (3, 5)])].into_iter().zip(most) {
    let weeks = 52; let mut d = Dice(0x9E37_79B9_7F4A_7C15); let (mut woken, mut twice) = (0, 0); let mut why = BTreeMap::<String, u32>::new();
    for n in 0..weeks * 700 { let (c, b, x) = (d.of(&class), d.of(build), d.of(EDIT)); let base = format!("https://w{}.test", n % 16); let log = Arc::new(Mutex::new(Vec::<Hit>::new()));
        for h in [base.clone(), "https://elsewhere.test".into()] { let l = log.clone(); fake::serve(&h, move |h| { let mut l = l.lock().unwrap(); l.push(h.clone()); if l.len() == 1 { None } else { Some((200, Json::Null)) } }) }
        let api = |h: &str, base: &str| j(&format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"{base}","sign_in":{{"key":{{"header":"{h}"}}}}}},"sources":[{{"kind":"use","path":"/sign_in/key/by","id":"k"}}]}}"#));
        let disk = Disk::default(); { let mut d = disk.now(); d.things.insert("k".into(), j(r#"{"use":"core.api_key","v":1,"data":{"key":"K"}}"#)); d.things.insert("a".into(), api("X-a", &base)); }
        let doc = j(&format!(r#"{{"use":"t/{}","v":1,"data":{{"n":1}},"sources":[{{"kind":"use","path":"/on","id":"a"}}]}}"#, ["k", "s", "w", "f"][c])); let first = Engine::start(&disk, reg(0), None).go("r", &doc); assert_eq!(first.as_ref().unwrap_err().why, Why::Unknown, "{first:?}");
        if x > 0 { disk.now().things.insert("a".into(), api("X-b", if x == 2 { "https://elsewhere.test" } else { &base })); }
        let r = Engine::start(&disk, reg(b), None).go("r", &doc); if r.is_err() { woken += 1; *why.entry(format!("class {c} build {b} edit {x}: {}", r.unwrap_err().text)).or_default() += 1 }
        let keys: std::collections::BTreeSet<_> = log.lock().unwrap().iter().map(|h| format!("{:?}", h.headers.iter().find(|(k, _)| k == "K"))).collect(); if c != 1 && (keys.len() > 1 || c > 1 && log.lock().unwrap().iter().filter(|h| h.method == "POST").count() > 1) { twice += 1 } }
    let mut l: Vec<_> = why.into_iter().collect(); l.sort_by_key(|x| std::cmp::Reverse(x.1)); assert!(twice == 0 && woken as f64 / weeks as f64 <= most, "{mix} {woken} {twice}"); println!("AWEEK [{mix}, {lock}] {:.1} people a week of 700; twice {twice}", woken as f64 / weeks as f64); for (k, n) in l.iter().take(7) { println!("AWEEK   {:>5.1} {k}", *n as f64 / weeks as f64) } } } }
