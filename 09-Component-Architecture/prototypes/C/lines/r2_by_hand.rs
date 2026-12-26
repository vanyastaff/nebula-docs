#[derive(Form)]
pub struct Api {
    base_url: Url,
    account: Option<Use<Signer<Http>>>,
}
impl Component for Api {
    type Kind = IsResource;
    const KEY: &'static str = "http.api";
    fn metadata() -> Metadata {
        Metadata::new("HTTP API", "Any HTTP API: its address and account")
    }
}
impl Resource for Api {
    type Wire = Http;
    fn address(&self) -> Address<Http> {
        Address::to(&self.base_url).signed_by(&self.account)
    }
}
