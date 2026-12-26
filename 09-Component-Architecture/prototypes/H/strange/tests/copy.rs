use b::{block_on, engine::*, json::Json, nodes::CATALOG, prelude::*, record::Call as Doc, store::*}; use std::sync::Arc;
#[test]
fn a_stranger_adds_a_request_to_a_connection_of_another_crate() {
    let store = Arc::<Store>::default(); let e = Engine::new(&[CATALOG, &[entry::<bucket::Bucket>(), entry::<strange::CopyTo>()]].concat(), store.clone()); e.save("k", r#"{"use":"core.api_key","v":1,"data":{"key":"K"}}"#); e.save("s3", r#"{"use":"s3.bucket","v":1,"data":{"login":null},"sources":[{"kind":"use","path":"/login","id":"k","of":"core.api_key"}]}"#);
    let d = Doc::parse(r#"{"use":"strange.copy_to","v":1,"data":{"s3":null,"from":"a","to":"b"},"sources":[{"kind":"use","path":"/s3","id":"s3","of":"s3.bucket"}]}"#).unwrap(); store.crash_at("after the send"); assert_eq!(block_on(e.step("r", &d, &Json::Null)), Err(Fault::Crash)); assert_eq!(block_on(e.step("r", &d, &Json::Null)).unwrap(), Ended::Done("etag-b".into()));
    assert_eq!(*bucket::WIRE.lock().unwrap(), ["GET a by K", "COPY a b by K", "COPY a b by K"]); println!("CATALOG {}", entry::<strange::CopyTo>().card().get("sends"));
}
