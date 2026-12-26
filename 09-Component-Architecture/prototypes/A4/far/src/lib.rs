//! Three services that are not "one JSON request, one JSON answer": a consumer group, a file of 5 GB, a browser.
//! The fake broker, the vendor SDK and the browser stand in `fake.rs`; everything in the other files is what a plugin author writes.
pub mod browser; pub mod fake; pub mod kafka; pub mod s3;
use nb_sdk::*;
plugin! { key: "far", lock: "contract.lock", verbs: [<On<kafka::Kafka> as kafka::Topics>::VERBS, <On<s3::Bucket> as s3::Files>::VERBS, <On<browser::Chrome> as browser::Pages>::VERBS], things: [offer_connection::<kafka::Kafka>(), offer_connection::<s3::Bucket>(), offer_credential::<s3::AwsKey>(), offer_connection::<browser::Chrome>()] }
