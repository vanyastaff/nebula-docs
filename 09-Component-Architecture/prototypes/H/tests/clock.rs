//! Alone in its process, because it moves the clock.
mod common; use common::*;
#[test]
fn a_key_that_the_service_has_forgotten_is_not_used() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "a", "clk"); let d = doc(r#"{"use":"stripe.charge","v":1,"data":{"api":null,"card":"c","cents":5},"sources":[{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#); store.crash_at("after the send"); go(&e, "r", &d, &Json::Null).unwrap_err(); world::CLOCK.fetch_add(90_000, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(go(&e, "r", &d, &Json::Null), Err(Fault::Unknown(t)) if t.contains("forgotten its key"))); assert_eq!(sent("clk").len(), 1);
}
