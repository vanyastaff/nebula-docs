use form::form;
#[form(given_for(url, token))] struct Hook { url: String, token: form::Secret }
fn main() {}
