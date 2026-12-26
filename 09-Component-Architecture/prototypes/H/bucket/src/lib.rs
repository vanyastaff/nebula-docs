//! A connection over a vendor SDK that signs and sends by itself. `Gate::new(client)` is all its owner has to do.
use b::{nodes::ApiKey, prelude::*}; use std::sync::Mutex;
pub static WIRE: Mutex<Vec<String>> = Mutex::new(vec![]); pub static LOSE: Mutex<bool> = Mutex::new(false);
#[derive(Clone)] pub struct S3Client { key: String } #[derive(Debug)] pub enum SdkError { Timeout, Service(String) }
impl S3Client {
    fn say(&self, t: String) -> Result<(), SdkError> { WIRE.lock().unwrap().push(format!("{t} by {}", self.key)); if std::mem::take(&mut *LOSE.lock().unwrap()) { Err(SdkError::Timeout) } else { Ok(()) } }
    pub async fn copy_object(&self, from: &str, to: &str) -> Result<String, SdkError> { self.say(format!("COPY {from} {to}")).map(|()| format!("etag-{to}")) }
    pub async fn get_object(&self, name: &str) -> Result<String, SdkError> { self.say(format!("GET {name}")).map(|()| name.into()) }
}
pub fn miss(e: SdkError) -> Miss { match e { SdkError::Timeout => Miss::Unknown("timeout".into()), SdkError::Service(w) => Miss::Refused(w) } }
/// S3
#[derive(Form)] pub struct Bucket { login: Use<ApiKey> }
#[component("s3.bucket")]
impl Bucket {
    async fn run(self, cx: Cx<Self>) -> Result<Open<Gate<S3Client>>> { Ok(Open(Gate::new(S3Client { key: self.login.now().await?.expose(&cx.opening()).to_string() }))) }
}
