//! Stand-in for `task schema:seal`. The bootstrap crate feature is not needed: `v1` has no past.
use nebula_form::{Rooted, seal};
use std::path::Path;
fn main() -> Result<(), String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("forms");
    let payout = dir.join(format!("{}.json", demo::v1::Payout::ID));
    if !payout.exists() || std::env::args().any(|a| a == "again") {
        let _ = std::fs::remove_file(&payout);
        println!(
            "edition 1: {}",
            seal::<demo::v1::Payout>(&payout, &demo::kinds())?
        );
    }
    let time = dir.join("core.datetime.json");
    println!("core.datetime: {}", seal::<demo::q1::v1::DateTime>(&time, &demo::kinds())?);
    let http = dir.join("http.request.json");
    println!(
        "http.request: {}",
        seal::<demo::t1::RequestInput>(&http, &demo::kinds())?
    );
    Ok(())
}
