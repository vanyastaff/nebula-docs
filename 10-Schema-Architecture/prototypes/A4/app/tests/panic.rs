//! Judge 3: a field with a default moves into a group that was there already, and a stored document does not hold it.
//! `upgrade_from` of A as delivered panics here (history.rs, `same_arm`), though rustc accepts the release.
use form::*; use serde_json::json;
#[form] #[derive(Debug)] pub struct Net { pub host: String }
#[form(name = "Net")] #[derive(Debug)] pub struct Net2 { pub host: String, #[was("/port")] #[ask(default = 80)] pub port: u16 }
#[form(name = "R")] #[derive(Debug)] pub struct R1 { pub net: Net, #[ask(default = 80)] pub port: u16 }
#[form(name = "R")] #[derive(Debug)] pub struct R2 { pub net: Net2 }
#[test] fn a_field_into_a_group_that_was_there() {
    println!("rustc would say {:?}", covers_now("R@1", &release(1, R1::SHAPE), R2::SHAPE));
    let mut p = Past::default(); let id = p.put(R1::SHAPE);
    for (data, want) in [(json!({"net": {"host": "h"}, "port": 5}), json!({"net": {"host": "h", "port": 5}})), (json!({"net": {"host": "h"}}), json!({"net": {"host": "h"}}))] {
        let d = Draft { form: Some(id.clone()), ..Draft::new(data) };
        let (u, c) = upgrade_from(&[release(1, R1::SHAPE)], &Ref::Const(R2::SHAPE), d).unwrap(); println!("{} {c:?}", u.data); assert_eq!(u.data, want);
    }
}
