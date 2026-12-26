#[derive(Data)]
pub struct NewMail {
    label: String,
}
impl Listing for NewMail {
    const KEY: &'static str = "gmail.new_mail";
    type On = Gmail;
    type Item = Mail;
    type Mark = u64;
    type Page = History;
    fn metadata() -> Metadata {
        Metadata::new("New mail", "Starts a run for each new message")
    }
    fn request(&self, since: Option<&u64>) -> Result<HttpRequest, Fault> {
        Ok(HttpRequest::get("/history").query("startHistoryId", since))
    }
    fn found(page: History) -> Found<Mail, u64> {
        Found::by(page.mails, |m| m.id.clone(), page.id)
    }
}
