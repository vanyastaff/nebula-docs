//! A vendor SDK with its own transport and its keys at construction, and a file that no memory and no ledger holds.
use crate::fake::{S3Client, SdkError};
use nb_sdk::*;

#[derive(Form)] pub struct Get { name: String }
#[derive(Form)] pub enum Change { Create { name: String }, Part { id: String, n: u32, bytes: Blob }, Complete { id: String, name: String, tags: Vec<String> }, Abort { id: String } }
#[derive(Form)] pub struct Object { pub bytes: Blob }
#[derive(Form)] pub struct Said { id: Option<String>, tag: Option<String> }
impl Ask for Get { type Answer = Object; }
impl Ask for Change { type Answer = Said; }

pub struct S3; pub struct S3Target { host: String, bucket: String, login: On<Keys> }
impl Target for S3Target { type Wire = S3; fn place(&self) -> String { format!("{}/{}", self.host, self.bucket) } }
pub fn miss(e: SdkError) -> Miss { match e { SdkError::Timeout => Miss::Unknown("no answer".into()), SdkError::Service(w) if w.starts_with("NoSuch") => Miss::Gone(w), SdkError::Service(w) => Miss::Refused(w) } }
impl Wire for S3 {
    const KEY: &'static str = "s3";
    type Target = S3Target; type Client = S3Client; type Read = Get; type Write = Change; type Keyed = NoKey<Said>;
    async fn open(to: S3Target, pass: &Pass) -> Result<S3Client> { let keys = to.login.now(&to.host, pass)?; S3Client::connect(&to.bucket, &keys.id, keys.secret.open(pass)).await.map_err(|e| Fault::new(Why::Later, format!("{e:?}"))) }
    async fn read(c: &S3Client, g: Get, pass: &Pass) -> Result<Object, Miss> { let mut file = None;
        c.get_object(&g.name, |more| { file = Some(pass.store(file.take(), more).map_err(|f| f.text)?); Ok(()) }).await.map_err(miss)?;
        Ok(Object { bytes: file.ok_or(Miss::Refused("empty".into()))? }) }
    async fn write(c: &S3Client, ask: Put<S3>, pass: &Pass) -> Result<Said, Miss> {
        let (mut id_, mut tag) = (None, None);
        match ask { Put::Keyed(k, _) => k.never(),
            Put::Write(Change::Create { name }) => id_ = Some(c.create_multipart_upload(&name).await.map_err(miss)?),
            Put::Write(Change::Part { id, n, bytes }) => { let mut at = 0; tag = Some(c.upload_part(&id, n, |b| { let k = pass.bytes(&bytes, at, b).map_err(|f| f.text)?; at += k as u64; Ok(k) }).await.map_err(miss)?) }
            Put::Write(Change::Complete { id, name, .. }) => c.complete_multipart_upload(&id, &name).await.map_err(miss)?,
            Put::Write(Change::Abort { id }) => c.abort_multipart_upload(&id).await.map_err(miss)? }
        Ok(Said { id: id_, tag })
    }
    fn shut(c: &S3Client) { c.close() }
}
#[derive(Secret)] #[secret("aws.keys")] pub struct Keys { id: String, secret: Sealed }
/// An access key.
#[credential("aws.access_key", "AWS access key", hosts = ["*.amazonaws.com"])] pub fn AwsKey(id: String, secret: Sealed) -> Result<Leased<Keys>> { Ok(Leased::for_good(Keys { id, secret })) }
/// A bucket.
#[connection("s3.bucket", "S3 bucket")] pub fn Bucket(region: String, bucket: String, login: On<Keys>) -> Result<S3Target> { Ok(S3Target { host: format!("s3.{region}.amazonaws.com"), bucket, login }) }

#[derive(Form)] pub struct Upload { id: String }
impl Ends for Upload { type On = Bucket; fn end(&self) -> Change { Change::Abort { id: self.id.clone() } } }
#[verbs]
impl Files for On<Bucket> {
    /// Uploads a file of any size, in parts. What was sent is not sent again after a crash; if it fails or is cancelled, S3 forgets the parts.
    #[verb("upload", "Upload a file")]
    async fn upload(&self, name: String, file: Blob, part_mb: u64, begin: Step<Again>, open: Hold<Upload>, part: Steps<Again>, complete: Step<Again>) -> Result<u64> {
        let id = self.send(begin, Change::Create { name: name.clone() }).await?.id.unwrap_or_default();
        let up = self.keep(open, Upload { id })?;
        let mut tags = vec![];
        for (n, bytes) in file.parts(part_mb << 20) { tags.extend(self.send(part.at(n)?, Change::Part { id: up.id.clone(), n, bytes }).await?.tag) }
        self.send(complete, Change::Complete { id: up.id.clone(), name, tags }).await?;
        up.closed()?;
        Ok(file.len)
    }
    /// Downloads an object of any size into a file.
    #[verb("download", "Download a file")]
    async fn download(&self, name: String) -> Result<Object> { self.read(Get { name }).await }
}
