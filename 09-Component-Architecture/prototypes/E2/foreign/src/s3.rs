use crate::vendor::{S3Client, SdkError};
use sdk::*;
form! { pub struct KeySetup { id: String, secret: String } }
#[component(Credential, key = "aws.keys", name = "AWS access key", about = "An access key", config = KeySetup)]
pub struct AwsKey;
impl Credential for AwsKey {
    type Live = KeySetup;
    type State = KeySetup;
    async fn obtain(s: &KeySetup, _: &()) -> Result<KeySetup, Fault> {
        Ok(s.clone())
    }
    fn live(s: &KeySetup) -> KeySetup {
        s.clone()
    }
}
form! { pub struct BucketConfig { region: String, bucket: String } }
needs! { pub struct BucketNeeds { login: On<AwsKey> } }
#[component(Resource, key = "s3.bucket", name = "S3 bucket", about = "A bucket", config = BucketConfig, needs = BucketNeeds)]
pub struct Bucket;
impl Resource for Bucket {
    type Live = (S3Client, String);
    async fn open(c: &BucketConfig, n: &BucketNeeds, _: &Inside) -> Result<Self::Live, Fault> {
        let keys = n.login.now()?;
        let client = S3Client::connect(&c.region, &keys.id, &keys.secret).await.or_else(|e| bad(format!("{e:?}")))?;
        Ok((client, c.bucket.clone()))
    }
}
form! { #[component(Operation, on = Bucket, name = "Put an object", about = "Stores an object")] pub struct Put { name: String, body: String } }
impl Operation<Bucket> for Put {
    type Does = does::Idempotent;
    type Output = String;
    const KEY: &'static str = "s3.put_object";
    async fn send(&self, (s3, bucket): &(S3Client, String), _: &Inside<does::Idempotent>) -> Result<Json, Miss> {
        match s3.put_object(bucket, &self.name, self.body.clone().into_bytes()).await {
            Ok(etag) => Ok(etag.into()),
            Err(SdkError::Timeout) => Err(Miss::Unknown("timeout".into())),
            Err(SdkError::Service(why)) => Err(Miss::Refused(why)),
        }
    }
}
