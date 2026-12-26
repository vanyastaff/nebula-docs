use duel::*; use serde_json::{Value, json}; use std::collections::BTreeMap;
#[derive(Default, Debug)] struct Sum { walks: usize, hops: usize, same: usize, told: usize, refused: usize, silent: usize, mute_default: usize, lost_silent: usize, round: usize, round_same: usize, round_told: usize, round_bad: usize }
/// Goes a way through the builds. `Err`: what was wrong in silence.
fn walk<S: Side>(s: &mut S, ms: &[M], way: &[usize], d: &Doc, edit: bool, sum: &mut Sum, show: &mut Vec<String>) -> String {
    let h = s.start(way[0], d); let Some(c) = h.clean else { return String::new() }; sum.walks += 1;
    let mut now = mean(&ms[way[0]], &c); let mut mem: Mean = now.clone(); let first = now.clone(); let mut at = way[0]; let mut any_told = false; let mut edited = None;
    for (n, &to) in way.iter().enumerate().skip(1) {
        let h = s.open(to); sum.hops += 1;
        let Some(c) = &h.clean else { sum.refused += 1; return format!("refused {at}->{to} {}", h.why) };
        let next = mean(&ms[to], c); let (mut told, mut silent, mut lost) = (false, None, None);
        let paths = |uid: u32| -> Vec<String> { ms[at].f.iter().chain(&ms[to].f).filter(|f| f.uid == uid).map(F::path).collect() };
        let said = |uid: u32| paths(uid).iter().any(|p| h.told.iter().any(|t| t == p || p.starts_with(&format!("{t}/"))));
        for f in &ms[to].f {
            let got = next.get(&f.uid); let def = match &f.ab { Ab::Def(v) => v.clone(), _ => Value::Null };
            let had = ms[at].f.iter().any(|g| g.uid == f.uid);
            let same = match (now.get(&f.uid), got) { (Some(a), Some(b)) => a == b, (None, None) => true, (None, Some(b)) => *b == def || (!had || h.told.iter().any(|t| *t == f.path())) && mem.get(&f.uid) == Some(b), (Some(_), None) => false };
            if !same { if said(f.uid) || had && now.get(&f.uid) == Some(&Value::Null) && got.is_none() { told = true } else if got.is_none() && ms[at].f.iter().any(|g| g.uid == f.uid && matches!(&g.ab, Ab::Def(d) if now.get(&f.uid) == Some(d))) { sum.mute_default += 1; told = true } else { silent = Some(format!("{} {:?} -> {:?}", f.path(), now.get(&f.uid), got)) } }
        }
        for f in &ms[at].f { if !ms[to].f.iter().any(|g| g.uid == f.uid) && now.get(&f.uid).is_some_and(|v| !v.is_null() && !matches!(&f.ab, Ab::Def(d) if d == v)) { if said(f.uid) { told = true } else { lost = Some(f.path()) } } }
        if silent.is_some() || lost.is_some() { if silent.is_some() { sum.silent += 1 } else { sum.lost_silent += 1 } show.push(format!("way {way:?} hop {at}->{to} {:?} silent {silent:?} lost {lost:?}\n   doc {} {:?}\n   {}\n   how {:?}", c, d.0, d.1, h.why, ms.iter().map(|m| &m.how).collect::<Vec<_>>())) }
        else if told { sum.told += 1; any_told = true } else { sum.same += 1 }
        mem.extend(next.clone()); now = next; at = to;
        if edit && n == 1 && let Some(f) = ms[to].f.iter().find(|f| f.k == K::Text && now.contains_key(&f.uid)) { s.edit(&f.path(), json!("EDIT")); now.insert(f.uid, json!("EDIT")); mem.insert(f.uid, json!("EDIT")); edited = Some(f.uid) }
    }
    if way.len() > 2 && way[0] == at { sum.round += 1; let mut want = first; if let Some(u) = edited && want.contains_key(&u) { want.insert(u, json!("EDIT")); } if want == now { sum.round_same += 1 } else if any_told { sum.round_told += 1 } else { sum.round_bad += 1 } return format!("round {}", want == now) }
    "arrived".into()
}
fn main() {
    let seed: u64 = std::env::args().nth(1).map_or(7, |s| s.parse().unwrap()); let chains: usize = std::env::args().nth(2).map_or(400, |s| s.parse().unwrap());
    let ways: [(&str, &[usize], bool); 7] = [("forward 0-2", &[0, 2], false), ("back 2-0", &[2, 0], false), ("there and back 0-2-0", &[0, 2, 0], false), ("back and forward 2-0-2", &[2, 0, 2], false), ("the same, edited", &[2, 0, 2], true), ("0-1-2-1-0", &[0, 1, 2, 1, 0], false), ("1-0-2", &[1, 0, 2], true)];
    let names = ["added", "renamed", "arm", "removed", "default", "kind", "group", "limit", "owed", "all kinds of change"];
    for only in 0..10 {
        let mut w = World { r: Rng(seed * 7919 + only as u64 + 1), uid: 0 }; let (mut a, mut c) = (Sum::default(), Sum::default()); let (mut sa, mut sc) = (vec![], vec![]); let mut no: BTreeMap<String, usize> = BTreeMap::new(); let mut bad_c = 0; let mut diff: BTreeMap<String, usize> = BTreeMap::new(); let mut ex: Vec<String> = vec![];
        for _ in 0..if only == 9 { chains } else { chains / 5 } {
            w.uid = 0; let m0 = w.first(); let o = (only < 9).then_some(only); let m1 = w.next(&m0, o); let m2 = w.next(&m1, o); let ms = [m0, m1, m2];
            let ga = A::new(&ms).or_else(|e| if only == 5 { *no.entry("named by rustc, forced".into()).or_default() += 1; A::make(&ms, false) } else { Err(e) }); let gc = C::new(&ms);
            if let Err(e) = &ga { *no.entry(e.split(':').next().unwrap().chars().filter(|c| !c.is_ascii_digit()).collect::<String>() + ": " + &e.split_whitespace().skip(4).filter(|w| !w.contains('/') && !w.contains('`')).take(12).collect::<Vec<_>>().join(" ")).or_default() += 1 }
            if gc.is_err() { bad_c += 1 }
            let (Ok(mut x), Ok(mut y)) = (ga, gc) else { continue };
            for (_, way, edit) in &ways { for _ in 0..3 { let d = w.doc(&ms[way[0]]); let p = walk(&mut x, &ms, way, &d, *edit, &mut a, &mut sa); let q = walk(&mut y, &ms, way, &d, *edit, &mut c, &mut sc); let t = |s: &str| s.split(' ').take(2).collect::<Vec<_>>().join(" "); if t(&p) != t(&q) { *diff.entry(format!("A {} | C {}", t(&p), t(&q))).or_default() += 1; if ex.len() < 60 { ex.push(format!("way {way:?} {} {:?}\n   A {p}\n   C {q}\n   how {:?}\n   {}", d.0, d.1, ms.iter().map(|m| &m.how).collect::<Vec<_>>(), ms.iter().map(|m| format!("{:?}", m.f.iter().map(|f| (f.path(), f.arm, &f.ab)).collect::<Vec<_>>())).collect::<Vec<_>>().join("\n   "))) } } } }
        }
        println!("== {}  (not releasable in A {no:?}, in C {bad_c})\n A {a:?}\n C {c:?}\n differ {diff:?}", names[only]); let n: usize = std::env::var("DIFF").map_or(0, |s| s.parse().unwrap()); for e in ex.iter().step_by((ex.len() / n.max(1)).max(1)).take(n) { println!("  * {e}") }
        for (n, l) in [("A", &sa), ("C", &sc)] { for s in l.iter().take(std::env::var("SHOW").map_or(0, |s| s.parse().unwrap())) { println!("  {n} SILENT {s}") } }
    }
}
