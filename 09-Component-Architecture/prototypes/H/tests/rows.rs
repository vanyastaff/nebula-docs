//! The judge's question, attacked with random edits by a tool that moves rows and knows nothing about connections.
use b::{json::Json, record::*};
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng { fn below(&mut self, n: usize) -> usize { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; (self.0 % n.max(1) as u64) as usize } }
#[derive(Clone, Copy, Debug)]
enum Op { Swap(usize, usize), Copy(usize, usize), Delete(usize), Blank(usize), Rename(usize, usize) }
fn plan(r: &mut Rng) -> Vec<Op> { (0..1 + r.below(5)).map(|_| { let (a, b) = (r.below(8), r.below(8)); match r.below(5) { 0 => Op::Swap(a, b), 1 => Op::Copy(a, b), 2 => Op::Delete(a), 3 => Op::Blank(a), _ => Op::Rename(a, b) } }).collect() }
fn row(t: &str) -> Json { Json::obj([("db", Json::Null), ("table", t.into())]) }
fn edit<T: Clone>(l: &mut Vec<T>, ops: &[Op], blank: impl Fn() -> T, copy: impl Fn(&T) -> T, mut rename: impl FnMut(&mut Vec<T>, usize, usize)) {
    for op in ops { let n = l.len(); match *op {
        Op::Swap(a, b) if n > 0 => l.swap(a % n, b % n), Op::Copy(a, b) if n > 0 => { let c = copy(&l[a % n]); l.insert(b % (n + 1), c) } Op::Delete(a) if n > 0 => { l.remove(a % n); }
        Op::Blank(a) => l.insert(a % (n + 1), blank()), Op::Rename(a, b) if n > 0 => rename(l, a % n, b), _ => {} } }
}
/// `Some(wrong)` if the document is accepted: rows whose connection is not the one that was chosen for that table.
fn judge(pairs: Vec<(String, Option<String>)>) -> Option<usize> { // a row without a connection is refused before the run
    if pairs.iter().any(|(_, c)| c.is_none()) { return None } Some(pairs.iter().filter(|(t, c)| c.as_deref() != Some(&format!("res_{t}"))).count())
}
const NAMES: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

fn flat(ops: &[Op]) -> Option<usize> { // today: rows in `data`, addresses with numbers
    let mut rows: Vec<Json> = ["a", "b", "c"].iter().map(|t| row(t)).collect(); edit(&mut rows, ops, || row("new"), Clone::clone, |_, _, _| {});
    let sources = (0..3).map(|i| Source::Expression { at: format!("/to/{i}/db"), text: format!("res_{}", NAMES[i]) }).collect(); // value sources may count: this is `NodeParameters` as it is
    let r: Record = Record::new(Json::obj([("to", Json::List(rows))]), sources).ok()?;
    judge(r.data().get("to").list().iter().enumerate().map(|(i, x)| (x.get("table").str().unwrap().into(), match r.source(&format!("/to/{i}/db")) { Some(Source::Expression { text, .. }) => Some(text.clone()), _ => None })).collect())
}
fn keyed(ops: &[Op]) -> Option<usize> { // the source idea: rows in an object, addresses with row names
    let mut rows: Vec<(String, Json)> = ["a", "b", "c"].iter().map(|t| (t.to_string(), row(t))).collect();
    edit(&mut rows, ops, || ("a".into(), row("new")), |x| (format!("{}2", x.0), x.1.clone()), |l, i, n| l[i].0 = NAMES[n].into());
    let n = rows.len(); let map: BTreeMap<_, _> = rows.into_iter().collect(); if map.len() != n { return None } // two rows of one name: refused
    let sources = NAMES[..3].iter().map(|t| Source::Use { at: format!("/to/{t}/db"), pin: Chosen { id: format!("res_{t}"), of: "x".into() } }).collect();
    let r: Record = Record::new(Json::obj([("to", Json::Obj(map))]), sources).ok()?; let Json::Obj(to) = r.data().get("to") else { return None };
    judge(to.iter().map(|(k, x)| (x.get("table").str().unwrap().into(), match r.source(&format!("/to/{k}/db")) { Some(Source::Use { pin, .. }) => Some(pin.id.clone()), _ => None })).collect())
}
fn records(ops: &[Op]) -> Option<usize> { // this design, edited as JSON text by the same ignorant tool
    let one = |name: &str, t: &str, id: Option<&str>| Json::obj([("name", name.into()), ("data", row(t)), ("sources", Json::List(id.map(|i| Json::obj([("kind", "use".into()), ("path", "/db".into()), ("id", i.into()), ("of", "x".into())])).into_iter().collect()))]);
    let named = |x: &Json, n: &str| { let mut x = x.clone(); if let Json::Obj(o) = &mut x { o.insert("name".into(), n.into()); } x };
    let mut rows: Vec<Json> = NAMES[..3].iter().map(|t| one(t, t, Some(&format!("res_{t}")))).collect();
    edit(&mut rows, ops, || one("a", "new", None), |x| named(x, &format!("{}2", x.get("name").str().unwrap())), |l, i, n| l[i] = named(&l[i], NAMES[n]));
    let doc = Json::obj([("data", Json::obj([("to", Json::Null)])), ("sources", Json::List(vec![Json::obj([("kind", "rows".into()), ("path", "/to".into()), ("rows", Json::List(rows))])]))]);
    let r = Record::read(&Json::parse(&doc.to_string()).unwrap()).ok()?; let Some(Source::Rows { rows, .. }) = r.source("/to") else { return None };
    judge(rows.iter().map(|w| (w.record.data().get("table").str().unwrap().into(), match w.record.source("/db") { Some(Source::Use { pin, .. }) => Some(pin.id.clone()), _ => None })).collect())
}
#[test]
fn random_edits_never_give_a_row_the_connection_of_another() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15); let mut score = [(0, 0); 3]; const N: usize = 100_000;
    for _ in 0..N { let ops = plan(&mut r); for (s, f) in score.iter_mut().zip([flat, keyed, records]) { if let Some(wrong) = f(&ops) { s.0 += 1; if wrong > 0 { s.1 += 1 } } } }
    println!("documents {N}: accepted / with a row on a wrong connection: flat {:?}, named keys {:?}, records {:?}", score[0], score[1], score[2]);
    assert!(score[0].1 > 1000 && score[1].1 > 100, "the control designs must show the bug, or the attack is too weak: {score:?}"); assert!(score[2].0 > 10_000 && score[2].1 == 0);
}
#[test]
fn an_address_that_counts_or_enters_a_row_is_refused() {
    let pin = || Chosen { id: "res_x".into(), of: "x".into() }; let list = Json::obj([("to", Json::List(vec![row("a")]))]);
    assert_eq!(Record::new(list, vec![Source::Use { at: "/to/0/db".into(), pin: pin() }]).unwrap_err(), "no place /to/0/db for its source");
    let rows = Source::Rows { at: "/to".into(), rows: vec![Row { name: "a".into(), record: Record::new(row("a"), vec![]).unwrap() }] };
    assert_eq!(Record::new(Json::obj([("to", Json::Null)]), vec![rows, Source::Use { at: "/to/a/db".into(), pin: pin() }]).unwrap_err(), "no place /to/a/db for its source");
}
/// What the design does NOT stop, so that nobody finds it for us: typing the values of row b into row a.
#[test]
fn swapping_only_the_values_of_two_rows_is_an_edit_of_values() {
    let one = |t: &str, id: &str| Row { name: t.into(), record: Record::new(row(t), vec![Source::Use { at: "/db".into(), pin: Chosen { id: id.into(), of: "x".into() } }]).unwrap() };
    let mut r = Record::new(Json::obj([("to", Json::Null)]), vec![Source::Rows { at: "/to".into(), rows: vec![one("a", "res_a"), one("b", "res_b")] }]).unwrap();
    r.edit(&[Hop::Row("/to", "a")], Edit::Put("/table".into(), "b".into()), By::Machine).unwrap(); let a = r.row("/to", "a").unwrap();
    assert_eq!(a.data().get("table").str(), Some("b")); assert!(matches!(a.source("/db"), Some(Source::Use { pin, .. }) if pin.id == "res_a"));
}
#[test]
fn a_machine_copies_the_row_but_not_the_right_and_can_never_name_a_connection() {
    let one = Row { name: "a".into(), record: Record::new(row("a"), vec![Source::Use { at: "/db".into(), pin: Chosen { id: "res_a".into(), of: "x".into() } }]).unwrap() };
    let mut r = Record::new(Json::obj([("to", Json::Null)]), vec![Source::Rows { at: "/to".into(), rows: vec![one] }]).unwrap();
    r.edit(&[], Edit::CopyRow("/to".into(), "a".into(), "p".into()), By::Person).unwrap(); r.edit(&[], Edit::CopyRow("/to".into(), "a".into(), "m".into()), By::Machine).unwrap(); r.edit(&[], Edit::MoveRow("/to".into(), "a".into(), 9), By::Machine).unwrap();
    let mut u = vec![]; r.uses("", &mut u); assert_eq!(u.iter().map(|(at, p)| format!("{at}={}", p.id)).collect::<Vec<_>>(), ["/to[p]/db=res_a", "/to[a]/db=res_a"]); // order of the rows; `m` asks again
    assert!(matches!(r.row("/to", "m").unwrap().source("/db"), Some(Source::Open { .. })));
    // whatever a model puts as a value stays a value
    r.edit(&[Hop::Row("/to", "m")], Edit::Put("/db".into(), Json::obj([("kind", "use".into()), ("id", "res_a".into())])), By::Machine).unwrap(); let mut u = vec![]; r.uses("", &mut u); assert_eq!(u.len(), 2);
}
