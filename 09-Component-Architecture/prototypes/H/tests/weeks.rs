//! How many people are woken by daily deploys. The same dice and the same cases are thrown at the engine of B2 (`arena/final/B.md`, question 4).
mod common; use common::*;
macro_rules! nodes { ($m:ident, $v:literal, $ups:expr, $field:ident, [$K:ident $S:ident $N:ident $F:ident], {$($more:tt)*}, {$($val:tt)*}) => { mod $m { use super::*;
    #[derive(Write)] #[http(POST "/w", keyed)] pub struct $K { n: i64, $($more)* } #[derive(Write)] #[http(PUT "/w", same)] pub struct $S { n: i64, $($more)* } #[derive(Write)] #[http(POST "/w", never)] pub struct $N { n: i64, $($more)* } #[derive(Write)] #[http(POST "/w", never, found = "/w/1")] pub struct $F { n: i64, $($more)* }
    nodes!(@ k, "t.k", $K, $v, $ups, $field, {$($val)*}); nodes!(@ s, "t.s", $S, $v, $ups, $field, {$($val)*}); nodes!(@ n, "t.n", $N, $v, $ups, $field, {$($val)*}); nodes!(@ f, "t.f", $F, $v, $ups, $field, {$($val)*});
    pub fn all() -> Vec<ComponentDefinition> { vec![entry::<k::T>(), entry::<s::T>(), entry::<n::T>(), entry::<f::T>()] } } };
    (@ $m:ident, $key:literal, $W:ident, $v:literal, $ups:expr, $field:ident, {$($val:tt)*}) => { pub mod $m { use super::*; #[derive(Form)] pub struct T { api: Use<Api>, $field: i64, w: May<super::$W> } impl Component for T { const KEY: &'static str = $key; const VERSION: u32 = $v; const UPGRADES: &'static [Upgrade] = $ups; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.w, &self.api, &super::$W { n: self.$field, $($val)* }).await } } } } }
nodes!(same, 1, &[], n, [K S N F], {}, {}); nodes!(more, 1, &[], n, [K S N F], { source: String }, { source: "nebula".into() }); nodes!(field, 2, &[Upgrade::to(2, &[Step::Move { from: "/n", to: "/count" }])], count, [K S N F], {}, {}); nodes!(name, 1, &[], n, [K2 S2 N2 F2], {}, {});
fn all(b: usize) -> Vec<ComponentDefinition> { [same::all, more::all, field::all, name::all][b]() }
struct Dice(u64); impl Dice { fn of(&mut self, w: &[(usize, u64)]) -> usize { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; let mut n = self.0 % w.iter().map(|x| x.1).sum::<u64>(); for (i, p) in w { if n < *p { return *i } n -= p } unreachable!() } }
type Mix = [(usize, u64); 4]; const CLASSES: [&str; 4] = ["knows a key", "same", "never", "never, but can be found"];
const BUILD: &[(usize, u64)] = &[(0, 87), (1, 6), (2, 4), (3, 2), (4, 1)]; const BUILDS: [&str; 5] = ["component unchanged", "its request has one more field", "its form has a renamed field", "its write has a new name", "component gone"];
const EDIT: &[(usize, u64)] = &[(0, 95), (1, 4), (2, 1)]; const EDITS: [&str; 3] = ["connection unchanged", "header name or timeout edited", "address edited"];
/// One year of weeks: 7 deploys a week, 100 writes cut by each, answers lost. How many of them end at a person?
#[test] fn the_mix_of_the_tournament() { people_woken_in_a_week(&[(0, 60), (1, 25), (2, 10), (3, 5)]); }
/// Judge 2 (`weeks_sql.rs`): more writes that know no key.
#[test] fn the_mix_of_judge_2() { people_woken_in_a_week(&[(0, 25), (1, 35), (2, 35), (3, 5)]); }
/// Judge 1 (`/tmp/final-one/B4/tests/weeks.rs`).
#[test] fn the_mix_of_judge_1() { people_woken_in_a_week(&[(0, 35), (1, 25), (2, 30), (3, 10)]); }
fn people_woken_in_a_week(mix: &Mix) {
    let weeks = 52; let mut d = Dice(0x9E37_79B9_7F4A_7C15); let (mut woken, mut twice) = (0, 0); let mut why_ = BTreeMap::<String, u32>::new();
    for n in 0..weeks * 700 { let (c, b, x) = (d.of(mix), d.of(BUILD), d.of(EDIT)); let host = format!("w{}-{n}", mix[0].1); let conn = |h: &str, host: &str| format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"key":{{"header":"{h}","key":null}}}}}},"sources":[{{"kind":"use","path":"/auth/key/key","id":"k","of":"core.api_key"}}]}}"#);
        let store = Arc::<Store>::default(); let e = Engine::new(&with(&all(0)), store.clone()); e.save("k", r#"{"use":"core.api_key","v":1,"data":{"key":"K"}}"#); e.save("a", &conn("x", &host)); let doc = doc(&uses(["t.k", "t.s", "t.n", "t.f"][c], 1, "api", "a").replace(r#""api":null"#, r#""api":null,"n":1"#)); store.crash_at("after the send"); block_on(e.step("r", &doc, &Json::Null)).unwrap_err();
        let e = Engine::new(&if b == 4 { CATALOG.to_vec() } else { with(&all(b)) }, store); if x > 0 { e.save("a", &conn("y", if x == 2 { "elsewhere" } else { &host })) }
        if block_on(e.step("r", &doc, &Json::Null)).is_err() { woken += 1; *why_.entry(format!("{} | {} | {}", CLASSES[c], BUILDS[b], EDITS[x])).or_default() += 1; } if c != 1 && world::log(&host).iter().filter(|l| l.starts_with("POST")).count() > 1 { twice += 1 } world::at(&host, |s| s.log.clear()); }
    let mut l: Vec<_> = why_.into_iter().collect(); l.sort_by_key(|x| std::cmp::Reverse(x.1)); println!("WEEK {mix:?} {:.1} people a week, of 700 cut writes; sent twice: {twice}", woken as f64 / weeks as f64); for (k, n) in l.iter().take(9) { println!("WEEK {} {:>5.1}  {k}", mix[0].1, *n as f64 / weeks as f64) }
    assert_eq!(twice, 0);
}
