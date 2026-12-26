//! A third party. It knows the sdk, not plugin-http, and its credential works with `http.api`.
use sdk::*;
form! { pub struct KeySetup { key: String } }
pub struct AcmeKey; pub struct Signer { pub key: String }
impl HttpAuth for Signer { fn sign(&self, to: &Signing<'_>, h: &mut Vec<(String, String)>) { h.push(("x-acme".into(), format!("{}({} {})", self.key, to.method, to.path))); } }
impl Component for AcmeKey { type Kind = kind::Credential; type Config = KeySetup; type Needs = (); const KEY: &'static str = "acme.key"; fn metadata() -> Metadata { Metadata::new("Acme key", "Signs each request") } }
impl Credential for AcmeKey {
    type Live = Signer; type State = KeySetup;
    async fn obtain(s: &KeySetup, _: &()) -> Result<KeySetup, Fault> { Ok(s.clone()) }
    fn live(s: &KeySetup) -> Signer { Signer { key: s.key.clone() } }
    fn gives() -> Gives<Signer> { Gives::none().ability::<dyn HttpAuth>(|live| live) }
}
// C2: a credential from a credential.
form! { pub struct RoleSetup { role: String } }
needs! { pub struct RoleNeeds { base: On<AcmeKey> } }
pub struct AcmeRole;
impl Component for AcmeRole { type Kind = kind::Credential; type Config = RoleSetup; type Needs = RoleNeeds; const KEY: &'static str = "acme.role"; fn metadata() -> Metadata { Metadata::new("Acme role", "A short-lived key for a role") } }
impl Credential for AcmeRole {
    type Live = Signer; type State = KeySetup;
    async fn obtain(s: &RoleSetup, needs: &RoleNeeds) -> Result<KeySetup, Fault> { { let key = &needs.base.now()?.key; let said = net::wire("sts.acme", format!("assume {} with {key}", s.role)).or_else(|_| bad("sts says no"))?; Ok(KeySetup { key: format!("{}/{}/{key}", said.text().unwrap_or_default(), s.role) }) } }
    fn live(s: &KeySetup) -> Signer { Signer { key: s.key.clone() } }
    fn gives() -> Gives<Signer> { Gives::none().ability::<dyn HttpAuth>(|live| live) }
}
// S5, the hard half: one login became two alternatives that share no ability.
form! { pub struct PasswordSetup { password: String } }
pub struct AcmePassword;
impl Component for AcmePassword { type Kind = kind::Credential; type Config = PasswordSetup; type Needs = (); const KEY: &'static str = "acme.password"; fn metadata() -> Metadata { Metadata::new("Acme password", "Old accounts") } }
impl Credential for AcmePassword { type Live = String; type State = PasswordSetup; async fn obtain(s: &PasswordSetup, _: &()) -> Result<PasswordSetup, Fault> { Ok(s.clone()) } fn live(s: &PasswordSetup) -> String { s.password.clone() } }
form! { pub struct MailConfig { host: String } }
needs! { pub struct MailNeeds { password: Option<On<AcmePassword>>, token: Option<On<AcmeKey>> } }
pub struct AcmeMail;
impl Component for AcmeMail { type Kind = kind::Resource; type Config = MailConfig; type Needs = MailNeeds; const KEY: &'static str = "acme.mail";
    fn metadata() -> Metadata { Metadata::new("Acme mail", "A mail server").version(2, 0) }
    fn upgrades() -> Vec<Upgrade> { vec![Upgrade::from(1, 0).move_value("/server", "/host").split_need("auth", &[("acme.password", "password"), ("acme.key", "token")])] } }
impl Resource for AcmeMail { type Live = String; async fn open(c: &MailConfig, _: &MailNeeds, _: &Inside) -> Result<String, Fault> { Ok(c.host.clone()) } }
