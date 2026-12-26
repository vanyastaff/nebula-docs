//! The six components of the round 1 author attack, on the contract of round 2.
pub mod vendor; pub mod upsert; pub mod upload; pub mod listing; pub mod s3; pub mod looping; pub mod memory;
pub const PLUGIN: nb_sdk::Plugin = nb_sdk::Plugin { key: "author", lock: "", verbs: &[<nb_sdk::On<plug_github::Github> as upsert::Upsert>::VERBS, <nb_sdk::On<upload::Store> as upload::Uploads>::VERBS,
    <nb_sdk::On<plug_github::Github> as listing::Rows>::VERBS, <nb_sdk::On<s3::Bucket> as s3::Objects>::VERBS, <nb_sdk::On<memory::Memory> as memory::Cells>::VERBS, &[nb_sdk::verb::<looping::repeat_while>()]],
    things: &[nb_sdk::offer_connection::<upload::Store>(), nb_sdk::offer_connection::<s3::Bucket>(), nb_sdk::offer_credential::<s3::AwsKey>(), nb_sdk::offer_connection::<memory::Memory>()] };
