#[derive(Data)]
pub struct NewMail {
    label: String,
}
#[listing(key = "gmail.new_mail", name = "New mail", on = Gmail, page = History)]
impl NewMail {
    fn request(&self, since: Option<&u64>) -> Result<HttpRequest, Fault> {
        Ok(HttpRequest::get("/history").query("startHistoryId", since))
    }
    fn found(page: History) -> Found<Mail, u64> {
        Found::by(page.mails, |m| m.id.clone(), page.id)
    }
}
