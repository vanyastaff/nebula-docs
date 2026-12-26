use plugin_http::Api;
use sdk::{http::Get, *};
form! {
    pub struct Inbox {
        label: String,
    }
}
form! {
    pub struct Mail {
        id: String,
    }
}
form! {
    pub struct Mails {
        mails: Vec<Mail>,
        cursor: i64,
    }
}
#[component(Poll, key = "gmail.new_mail", name = "New mail", about = "Starts a run per mail", config = Inbox, needs = Only<Api>)]
pub struct NewMail;
impl Poll for NewMail {
    type Event = Mail;
    type Cursor = i64;
    fn id(m: &Mail) -> String {
        m.id.clone()
    }
    async fn poll(f: &Inbox, n: &Only<Api>, after: Option<i64>) -> Result<Found<Mail, i64>, Fault> {
        let after = after.map(|a| a.to_string()).unwrap_or("now".into());
        let page: Mails = n.on.run(Get::to(format!("/mails?label={}&after={after}", f.label))).await?;
        Ok(Found { events: page.mails, next: page.cursor })
    }
}
