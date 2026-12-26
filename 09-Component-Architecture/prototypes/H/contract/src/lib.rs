use b::prelude::*;

/// Shop key
/// The key from Settings > API
#[derive(Form)]
pub struct ShopKey { key: Secret }
#[derive(Gated)]
pub struct Signer { key: Secret }
impl SignHttp for Signer { fn sign(&self, h: &mut Headers) { h.push(("x-shop-key".into(), self.key.expose(h).into())) } }
impl Component for ShopKey {
    const KEY: &'static str = "shop.key";
    type Gives = Grant<Signer>;
    const OFFERS: &'static [Offer<Signer>] = offers![dyn SignHttp, only "api.shop.test"];
    async fn run(self, _: Cx<Self>) -> Result<Grant<Signer>> { Ok(Grant { secret: Signer { key: self.key }, until: None }) }
}

/// Shop
#[derive(Form)]
pub struct Shop { base_url: String, #[form(host = "base_url")] auth: Auth }
impl Component for Shop {
    const KEY: &'static str = "shop.api";
    type Gives = Open<HttpClient>;
    async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.base_url, self.auth))) }
}

#[derive(Data)]
pub struct Reserved { id: String }
#[derive(Data)]
pub struct Go { pub ship: bool }
#[derive(Write)]
#[http(POST "/reservations", keyed, gives = Reserved)]
pub struct Reserve { sku: String }
#[derive(Write)]
#[http(PUT "/reservations/{id}/ship", same)]
pub struct Ship { id: String }
#[derive(Write)]
#[http(DELETE "/reservations/{id}", same)]
pub struct Release { id: String }

/// Reserve, ask, ship
#[derive(Form)]
pub struct ShipAfterYes { shop: Use<Shop>, sku: String, reserve: May<Reserve>, ship: May<Ship>, release: May<Release> }
impl Component for ShipAfterYes {
    const KEY: &'static str = "shop.ship_after_yes";
    type Gives = Wait<Go, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Go, String>> {
        let id = cx.send(self.reserve, &self.shop, &Reserve { sku: self.sku }).await?.id;
        let release = Release { id: id.clone() };
        let open = cx.hold(cx.later(&self.release, &self.shop, &release)?);
        if cx.ask("Ship it?").within(3600).await?.is_some_and(|go| go.ship) {
            cx.send(self.ship, &self.shop, &Ship { id }).await?;
            open.closed();
            return Ok(Wait::done("shipped".into()));
        }
        cx.send(self.release, &self.shop, &release).await?;
        Ok(Wait::done("released".into()))
    }
}

#[derive(Data)]
pub struct Order { #[id] id: String, sku: String }
/// New order
#[derive(Form)]
pub struct OnOrder { signing_secret: Secret, sku: Option<String> }
impl Component for OnOrder {
    const KEY: &'static str = "shop.on_order";
    type Gives = Webhook<()>;
    async fn run(self, _: Cx<Self>) -> Result<Webhook<()>> { Ok(Webhook::pasted(())) }
}
impl Hook for OnOrder {
    const PROOF: Proof = Proof::hmac("x-shop-sign").prefix("v1=").over(|l| format!("{}.{}", l.header("x-shop-time"), l.raw)).fresh("x-shop-time", 300);
    const PASTE: &'static str = "Shop > Settings > Webhooks";
    type Sub = ();
    type Event = Order;
    fn secret(&self) -> Option<&Secret> { Some(&self.signing_secret) }
    async fn accept(self, _: &(), letter: Letter, _: &Ops<Self>) -> Result<Heard<Order>> {
        let order: Order = letter.read()?;
        Ok(if self.sku.is_none_or(|s| s == order.sku) { Heard::Events(vec![order]) } else { Heard::Nothing })
    }
}
pub const ENTRIES: &[ComponentDefinition] = entries![lock "../contract.lock"; ShopKey, Shop, ShipAfterYes, OnOrder];
