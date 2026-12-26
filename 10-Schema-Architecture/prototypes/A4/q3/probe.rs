use form::*; use serde_json::json;
struct Dsn(Secret);
impl Form for Dsn { const KIND: Kind = Kind::Sealed; const SHAPE: &'static Shape = &Shape::Sealed; fn take(n: Node) -> Result<Dsn, Defect> { Secret::take(n).map(Dsn) } }
#[form] struct Db { dsn: Dsn } #[form(name = "Db")] struct AsText { dsn: String } #[form(name = "Db")] struct AsJson { dsn: Json }
fn codes<T>(r: &Report<T>) -> Vec<String> { r.notes.iter().map(|n| format!("{} {}", n.at, n.code)).collect() }
#[test] fn kind() {
    let r = check::<Db>(Draft::new(json!({"dsn": "postgres://u:s3cret@h"}))); let hidden = !format!("{:?} {:?}", r.draft, r.notes).contains("s3cret");
    println!("q3 the draft hides it: {hidden}; the code gets it: {}", r.valid.unwrap().ready().unwrap().take().unwrap().dsn.0.reveal() == "postgres://u:s3cret@h");
    println!("q3 at the wrong key: {}", !format!("{:?}", check::<Db>(Draft::new(json!({"dns": "s3cret"}))).draft).contains("s3cret"));
    println!("q3 `\"\"`: {:?}; an expression: {:?}", codes(&check::<Db>(Draft::new(json!({"dsn": ""})))), codes(&check::<Db>(Draft::new(json!({"dsn": null})).expression("/dsn", "$x"))));
    let old = release(1, Db::SHAPE); println!("q3 it becomes a text: {}; any JSON: {}", covers_now("d@1", &old, AsText::SHAPE).is_err(), covers_now("d@1", &old, AsJson::SHAPE).is_err());
    println!("q3 form and document: {:?}; fits itself: {:?}", parse(&describe(Db::SHAPE), &Known::default()).map(|s| lint(&s)), fits(Aim::Stored, Db::SHAPE, Db::SHAPE));
    assert!(hidden);
}
