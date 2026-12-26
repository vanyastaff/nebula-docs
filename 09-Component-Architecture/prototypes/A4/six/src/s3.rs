use crate::vendor::{S3Client, SdkError};
use nb_sdk::*;

pub struct S3;
#[derive(Form)]
pub struct Get {
    name: String,
}
#[derive(Form)]
pub struct Store {
    name: String,
    body: String,
}
impl Ask for Get {
    type Answer = String;
}
impl Ask for Store {
    type Answer = String;
}
pub struct S3Target {
    region: String,
    bucket: String,
    login: On<Keys>,
}
impl Target for S3Target {
    type Wire = S3;
    fn place(&self) -> String {
        format!("{}/{}", self.region, self.bucket)
    }
}
fn miss(e: SdkError) -> Miss {
    match e {
        SdkError::Timeout => Miss::Unknown("timeout".into()),
        SdkError::Service(w) => Miss::Refused(w),
    }
}
impl Wire for S3 {
    const KEY: &'static str = "s3";
    type Target = S3Target;
    type Client = (S3Client, String);
    type Read = Get;
    type Write = Store;
    type Keyed = NoKey<String>;
    async fn open(to: S3Target, pass: &Pass) -> Result<Self::Client> {
        let keys = to.login.now(&format!("s3.{}.amazonaws.com", to.region), pass)?;
        let client = S3Client::connect(&to.region, &keys.id, keys.secret.open(pass)).await.map_err(|e| Fault::new(Why::Later, format!("{e:?}")))?;
        Ok((client, to.bucket))
    }
    async fn read((s3, bucket): &Self::Client, ask: Get, _: &Pass) -> Result<String, Miss> {
        s3.get_object(bucket, &ask.name).await.map(|b| String::from_utf8_lossy(&b).into()).map_err(miss)
    }
    async fn write((s3, bucket): &Self::Client, ask: Put<S3>, _: &Pass) -> Result<String, Miss> {
        match ask {
            Put::Write(p) => s3.put_object(bucket, &p.name, p.body.into_bytes()).await.map_err(miss),
            Put::Keyed(k, _) => k.never(),
        }
    }
    fn shut(_: &Self::Client) {}
}
#[derive(Secret)]
#[secret("aws.keys")]
pub struct Keys {
    id: String,
    secret: Sealed,
}
/// An access key.
#[credential("aws.access_key", "AWS access key", hosts = ["*.amazonaws.com"])]
pub fn AwsKey(id: String, secret: Sealed) -> Result<Leased<Keys>> {
    Ok(Leased::for_good(Keys { id, secret }))
}
/// A bucket.
#[connection("s3.bucket", "S3 bucket")]
pub fn Bucket(region: String, bucket: String, login: On<Keys>) -> Result<S3Target> {
    Ok(S3Target { region, bucket, login })
}
#[verbs]
impl Objects for On<Bucket> {
    /// Stores an object.
    #[verb("put_object", "Put an object")]
    async fn put_object(&self, name: String, body: String, store: Step<Again>) -> Result<String> {
        self.send(store, Store { name, body }).await
    }
}
