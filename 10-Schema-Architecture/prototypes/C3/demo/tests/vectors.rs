//! Per form: documents and what this server says about them (from B). `CASES=1` answers new documents.
use demo::nine::*;
use nebula_form::{Kinds, assert_admitted};
use std::path::PathBuf;

fn file(id: &str) -> PathBuf {
    PathBuf::from(format!("{}/forms/nine.{id}.cases.json", env!("CARGO_MANIFEST_DIR")))
}
#[test]
fn the_nine_forms_say_what_they_said() {
    let k = Kinds::core();
    assert_admitted::<ApiConfig>(&k, &file("http.api"));
    assert_admitted::<DatabaseConfig>(&k, &file("postgres.database"));
    assert_admitted::<StatementInput>(&k, &file("postgres.query"));
    assert_admitted::<DateTimeInput>(&k, &file("core.datetime"));
    assert_admitted::<IfInput>(&k, &file("core.if"));
    assert_admitted::<SwitchInput>(&k, &file("core.switch"));
    assert_admitted::<OAuth2Properties>(&k, &file("oauth2"));
    assert_admitted::<SigningKey>(&k, &file("signing_key"));
    assert_admitted::<SharedKey>(&k, &file("shared_key"));
}
/// A check that judges otherwise under its old name and number is named.
#[test]
fn another_judgement_under_an_old_name_is_found() {
    let text = std::fs::read_to_string(file("postgres.query")).unwrap();
    let dir = std::env::temp_dir().join(format!("cases-{}", std::process::id()));
    std::fs::write(&dir, text.replacen("/sql required", "/sql length", 1)).unwrap();
    let e = std::panic::catch_unwind(|| assert_admitted::<StatementInput>(&Kinds::core(), &dir));
    std::fs::remove_file(&dir).unwrap();
    let e = e.unwrap_err().downcast::<String>().unwrap();
    assert!(e.contains("said [\"/sql length\"] and says [\"/sql required\"]"), "{e}");
}
