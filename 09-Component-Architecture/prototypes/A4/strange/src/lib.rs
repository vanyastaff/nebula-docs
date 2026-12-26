//! Strangers. None of them owns the connection he uses, and none asked its owner or us for anything.
use nb_sdk::*;
use plug_far::{fake::S3Client, s3::{Bucket, S3, miss}};
use plug_http::{Http, HttpApi, HttpClient, path};

// ── 1. an operation of a vendor SDK that the owner of the connection did not write down ──
#[derive(Form)] pub struct CopyObject { from: String, to: String }
#[derive(Form)] pub struct Copied { etag: String }
impl Ask for CopyObject { type Answer = Copied; }
impl Bring for CopyObject { type Wire = S3; const KEY: &'static str = "strange.copy_object"; const CLASS: Class = Class::Again;
    async fn go(self, sdk: &S3Client, _: &str, _: &Pass) -> Result<Copied, Miss> { Ok(Copied { etag: sdk.copy_object(&self.from, &self.to).await.map_err(miss)? }) } }
#[derive(Form)] pub struct HeadObject { name: String }
impl Ask for HeadObject { type Answer = u64; }
impl Bring for HeadObject { type Wire = S3; const KEY: &'static str = "strange.head_object"; const CLASS: Class = Class::Read;
    async fn go(self, sdk: &S3Client, _: &str, _: &Pass) -> Result<u64, Miss> { sdk.head_object(&self.name).await.map_err(miss) } }
#[verbs] impl Copies for On<Bucket> {
    /// Copies an object inside a bucket.
    #[verb("copy", "Copy an object")]
    async fn copy(&self, from: String, to: String, copy: Step<CopyObject>, head: Look<HeadObject>) -> Result<u64> { self.send(copy, CopyObject { from, to: to.clone() }).await?; self.look(&head, HeadObject { name: to }).await }
}

// ── 2. a key that this service wants in the path and in the body, in a form of its own ──
#[derive(Form)] pub struct Transfer { cents: u64, to: String }
impl Ask for Transfer { type Answer = Json; fn good_for(&self) -> Option<u64> { Some(3600) } }
impl Bring for Transfer { type Wire = Http; const KEY: &'static str = "strange.transfer"; const CLASS: Class = Class::Once;
    async fn go(self, http: &HttpClient, key: &str, pass: &Pass) -> Result<Json, Miss> { let id = &base32hex(&sha256(key.as_bytes()))[..16];
        Ok(http.go("PUT", path!("/transfers/{id}"), Json::map([("nonce", Json::text(id)), ("cents", self.cents.write()), ("to", self.to.write())]), None, pass).await?.body) } }

// ── 3. an answer that is a stream of lines in a form the wire has never seen ──
#[derive(Form)] pub struct Tell { about: String }
#[derive(Form)] pub struct Story { text: String, words: u32 }
impl Ask for Tell { type Answer = Story; }
impl Bring for Tell { type Wire = Http; const KEY: &'static str = "strange.tell"; const CLASS: Class = Class::Again;
    async fn go(self, http: &HttpClient, _: &str, pass: &Pass) -> Result<Story, Miss> {
        let mut story = Story { text: String::new(), words: 0 };
        for line in http.go("POST", "/tell", self.write(), None, pass).await?.body.get("lines").items() { let w = line.at("/w").as_str().unwrap_or(""); pass.show(w); story.text.push_str(w); story.words += 1 }
        Ok(story) } }
#[verbs] impl Odds for On<HttpApi> {
    /// Sends money.
    #[verb("transfer", "Transfer")] async fn transfer(&self, cents: u64, to: String, pay: Step<Transfer>) -> Result<Json> { self.send(pay, Transfer { cents, to }).await }
    /// Tells a story while it is made.
    #[verb("tell", "Tell a story")] async fn tell(&self, about: String, tell: Step<Tell>) -> Result<Story> { self.send(tell, Tell { about }).await }
}
// ── 4. a login that signs method, path and body ──
#[derive(Secret)] #[secret("strange.signer", dyn plug_http::SignHttp)] pub struct Signer { key: Sealed }
impl plug_http::SignHttp for Signer { fn sign(&self, h: &mut plug_http::Headers, pass: &Pass) -> Result<()> { let text = format!("{}\n{}\n{}", h.1.method, h.1.path, hex(&sha256(h.1.body.as_bytes()))); let mac = hex(&hmac(self.key.open(pass).as_bytes(), text.as_bytes())); h.set("Authorization", format!("SIG {mac}")); Ok(()) } }
/// A key that signs each request as a whole.
#[credential("strange.signer", "Signing key")] pub fn SignerKey(key: Sealed) -> Result<Leased<Signer>> { Ok(Leased::for_good(Signer { key })) }
plugin! { key: "strange", lock: "contract.lock", verbs: [<On<Bucket> as Copies>::VERBS, <On<HttpApi> as Odds>::VERBS], things: [offer_credential::<SignerKey>()] }
