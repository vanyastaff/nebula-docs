//! Pairs of random forms with random documents: `fits` says yes and the consumer refuses = a lie. Run with FZ=<file>; without it, nothing.
use form::*;
use serde_json::{Value, json};
use std::sync::Arc;
#[test]
fn fuzz_pairs() {
    let Ok(files) = std::env::var("FZ") else { return };
    for file in files.split(',') {
        let (mut waits, mut early, mut late) = (0, vec![], 0);
        let (mut cov, mut cov_lie, mut cov_alarm) = (0, vec![], 0);
        let (mut pairs, mut skip, mut lie, mut yes, mut no, mut unknown, mut calm, mut same, mut alarm, mut lint_bad, mut round) = (0, 0, vec![], 0, 0, 0, 0, 0, vec![], 0, 0);
        for l in std::fs::read_to_string(file).unwrap().lines() {
            let v: Value = serde_json::from_str(l).unwrap(); let k = Known::default();
            let (Ok(a), Ok(b)) = (parse(&v["old"], &k), parse(&v["new"], &k)) else { skip += 1; continue };
            pairs += 1;
            if !lint(&a).is_empty() || !lint(&b).is_empty() { lint_bad += 1; if lint_bad < 3 { println!("  LINT {:?} {:?}", lint(&a), lint(&b)) } }
            if describe(&parse(&describe(&a), &k).unwrap()) != describe(&a) { round += 1 }
            let past = release(1, &a); let keeps = covers_now("f@1", &past, &b);
            let g = fits(Aim::Stored, &a, &b);
            if !fits(Aim::Stored, &a, &a).is_empty() { alarm.push(format!("SELF {:?} {}", fits(Aim::Stored, &a, &a), v["old"]["root"]["items"])) }
            if v["same"] == true { same += 1; if !g.is_empty() { alarm.push(format!("SAME {g:?} {} || {}", v["old"]["root"]["items"], v["new"]["root"]["items"])) } }
            let (a, b) = (Ref::Own(Arc::new(a)), Ref::Own(Arc::new(b)));
            let bad = v["docs"].as_array().unwrap().iter().chain([&json!({})]).find_map(|d| { check_shape(a.clone(), Draft::new(d.clone())).valid.as_ref()?; let r = check_shape(b.clone(), Draft::new(d.clone())); r.valid.is_none().then(|| format!("{d} {:?} old {} new {}", r.notes, v["old"]["root"]["items"], v["new"]["root"]["items"])) });
            // the law of the lock: no complaint and no mark = whatever was valid is valid after the upgrade, and keeps its arms
            if keeps.is_ok() { cov += 1; if let Some(l) = v["docs"].as_array().unwrap().iter().chain([&json!({})]).find_map(|d| {
                let was = check_shape(a.clone(), Draft::new(d.clone())); was.valid.as_ref()?;
                let (up, ch) = upgrade_from(&[past.clone()], &b, Draft { form: Some(past.id.to_string()), ..Draft::new(d.clone()) }).unwrap(); let r = check_shape(b.clone(), up.clone());
                (r.valid.is_none() || r.cases.iter().any(|(k, v)| was.cases.get(k).is_some_and(|w| w != v))).then(|| format!("{d} -> {} {ch:?} {:?} old {} new {}", up.data, r.notes, v["old"]["root"]["items"], v["new"]["root"]["items"])) }) { cov_lie.push(l) } } else if v["same"] == true { cov_alarm += 1 }
            // the law of waiting: an error before the run is an error after it on every way; no error before = some way is right
            for d in v["docs"].as_array().unwrap() { if d.get("b").is_some_and(Value::is_boolean) {
                let mut w = d.clone(); w["b"] = Value::Null; let now = check_shape(a.clone(), Draft::new(w).expression("/b", "$x"));
                let ways: Vec<bool> = [true, false].iter().map(|x| { let mut w = d.clone(); w["b"] = json!(x); check_shape(a.clone(), Draft::new(w)).valid.is_some() }).collect();
                waits += 1; if now.valid.is_none() && ways.contains(&true) { early.push(format!("{d} {:?} {}", now.notes, v["old"]["root"]["items"])) } if now.valid.is_some() && !ways.contains(&true) { late += 1 }
            } }
            let sure = g.iter().any(|g| matches!(g, Gap::No { .. }));
            match (g.is_empty(), bad) { (true, Some(b)) => lie.push(b), (true, None) => yes += 1, (false, Some(_)) => if sure { no += 1 } else { unknown += 1 }, (false, None) => calm += 1 }
        }
        println!("{file}: pairs {pairs} skipped {skip} | yes but breaks {} | yes, holds {yes} | no, breaks {no} | unknown, breaks {unknown} | alarm without a sample {calm} | same form {same}, alarms {} | lint refuses {lint_bad} | document changed by a round trip {round}", lie.len(), alarm.len());
        println!("  the lock lets {cov} pairs through | of which an old document breaks or changes its arm {} | complains about the same form {cov_alarm}", cov_lie.len()); cov_lie.sort_by_key(String::len); for x in cov_lie.iter().take(5) { println!("  LOCK {}", &x[..x.len().min(1400)]) }
        println!("  computed deciding value: {waits} drafts | refused too early {} | wrong on every way and seen only in the run {late}", early.len()); early.sort_by_key(String::len); for x in early.iter().take(3) { println!("  EARLY {}", &x[..x.len().min(900)]) }
        lie.sort_by_key(String::len); alarm.sort_by_key(String::len);
        for x in lie.iter().take(4) { println!("  LIE {}", &x[..x.len().min(1500)]) }
        for x in alarm.iter().take(4) { println!("  ALARM {}", &x[..x.len().min(1500)]) }
    }
}
