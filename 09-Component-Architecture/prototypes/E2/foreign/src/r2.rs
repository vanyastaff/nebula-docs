use sdk::{http::Http, *};
form! {
    pub struct ApiConfig {
        base_url: String,
        api_key_header: Option<String>,
    }
}
needs! {
    pub struct ApiNeeds {
        login: Option<On<dyn HttpAuth>>,
    }
}
#[component(Resource, key = "http.api", name = "HTTP API", about = "One API", config = ApiConfig, needs = ApiNeeds)]
pub struct Api;
impl Resource for Api {
    type Live = Http;
    async fn open(c: &ApiConfig, n: &ApiNeeds, _: &Inside) -> Result<Http, Fault> {
        let key_header = c.api_key_header.clone().unwrap_or("X-API-Key".into());
        Ok(Http { base: c.base_url.clone(), login: n.login.clone(), key_header })
    }
    async fn rotated(_: &Http, _: &ApiNeeds, _: &str) -> Result<Rotation, Fault> {
        Ok(Rotation::Applied)
    }
}
