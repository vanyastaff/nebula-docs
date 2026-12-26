//! Stands for `aws-sdk-s3`: own transport, own signing, keys at construction, own async methods.
use std::sync::{Arc, Mutex};
#[derive(Clone)] pub struct S3Client { region: String, key: String }
#[derive(Debug)] pub enum SdkError { Timeout, Service(String) }
pub static WIRE: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub static LOSE: Mutex<bool> = Mutex::new(false);
impl S3Client {
    pub async fn connect(region: &str, key: &str, _secret: &str) -> Result<S3Client, SdkError> { Ok(S3Client { region: region.into(), key: key.into() }) }
    pub async fn put_object(&self, bucket: &str, name: &str, body: Vec<u8>) -> Result<String, SdkError> {
        WIRE.lock().unwrap().push(format!("PUT {}/{bucket}/{name} {} by {}", self.region, body.len(), self.key));
        if std::mem::take(&mut *LOSE.lock().unwrap()) { return Err(SdkError::Timeout) }
        Ok(format!("etag-{name}"))
    }
    pub async fn get_object(&self, bucket: &str, name: &str) -> Result<Vec<u8>, SdkError> { if name == "gone" { Err(SdkError::Service("NoSuchKey".into())) } else { Ok(format!("{bucket}/{name}").into_bytes()) } }
}
pub type Shared = Arc<S3Client>;
