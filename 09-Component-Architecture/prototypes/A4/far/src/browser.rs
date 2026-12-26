//! N18 once more, with a session that cannot undo. A browser has hundreds of methods; the protocol below it has two messages, "look" and "do".
use crate::fake::Tab;
use nb_sdk::*;
use std::sync::Mutex;

#[derive(Form)] pub struct Look { method: String, params: Json }
#[derive(Form)] pub struct Do { method: String, params: Json }
#[derive(Form)] pub struct Seen { pub text: String, pub file: Option<Blob> }
impl Ask for Look { type Answer = Seen; }
impl Ask for Do { type Answer = (); }
fn ask(p: &[(&str, &str)]) -> Json { Json::map(p.iter().map(|(k, v)| (*k, Json::text(*v)))) }
// one line per method; whoever writes the line says whether it changes anything
pub fn navigate(url: &str) -> Do { Do { method: "navigate".into(), params: ask(&[("url", url)]) } }
pub fn click(selector: &str) -> Do { Do { method: "click".into(), params: ask(&[("selector", selector)]) } }
pub fn type_in(selector: &str, text: &str) -> Do { Do { method: "type".into(), params: ask(&[("selector", selector), ("text", text)]) } }
pub fn text_of(selector: &str) -> Look { Look { method: "text".into(), params: ask(&[("selector", selector)]) } }
pub fn screenshot() -> Look { Look { method: "screenshot".into(), params: Json::Null } }

pub struct Cdp; pub struct Farm { at: String } pub enum Window { Farm(String), Open { farm: String, tab: Mutex<Tab> } }
impl Target for Farm { type Wire = Cdp; fn place(&self) -> String { self.at.clone() } }
impl Window { fn go(&self, method: &str, params: &Json) -> Result<String, Miss> { match self { Window::Farm(_) => Err(Fault::wrong("open a session first").into()),
    Window::Open { farm, tab } => tab.lock().unwrap_or_else(std::sync::PoisonError::into_inner).cdp(farm, method, &|k| params.get(k).as_str().unwrap_or("").into()).map_err(Miss::Refused) } } }
impl Wire for Cdp {
    const KEY: &'static str = "browser";
    type Target = Farm; type Client = Window; type Read = Look; type Write = Do; type Keyed = NoKey<()>;
    async fn open(to: Farm, _: &Pass) -> Result<Window> { Ok(Window::Farm(to.at)) }
    async fn read(c: &Window, l: Look, pass: &Pass) -> Result<Seen, Miss> { let text = c.go(&l.method, &l.params)?; Ok(Seen { file: if l.method == "screenshot" { Some(pass.store(None, &[1; 90_000])?) } else { None }, text }) }
    async fn write(c: &Window, ask: Put<Cdp>, _: &Pass) -> Result<(), Miss> { match ask { Put::Write(d) => c.go(&d.method, &d.params).map(drop), Put::Keyed(k, _) => k.never() } }
    fn shut(_: &Window) {}
}
impl Sessions for Cdp {
    const UNDOES: bool = false;
    async fn begin(c: &Window, _: &Pass) -> Result<Window> { match c { Window::Farm(at) | Window::Open { farm: at, .. } => Ok(Window::Open { farm: at.clone(), tab: Mutex::default() }) } }
    async fn end(_: &Window, _: bool, _: &Pass) -> Result<(), Miss> { Ok(()) }
}
/// Browsers to rent.
#[connection("browser.farm", "Browser")] pub fn Chrome(endpoint: String) -> Result<Farm> { Ok(Farm { at: endpoint }) }
#[derive(Form)] pub struct Entry1 { selector: String, text: String }
#[verbs]
impl Pages for On<Chrome> {
    /// One browser window for the nodes that stand on it.
    #[verb("session", "Browser session")] async fn session(&self) -> Result<Open<Chrome>> { self.begin().await }
    /// Opens a page and fills in a form.
    #[verb("fill", "Fill in a page")]
    async fn fill(&self, url: String, entries: Vec<Entry1>, go: Step<Again>, entry: Steps<Again>) -> Result<()> {
        self.send(go, navigate(&url)).await?;
        for e in &entries { self.send(entry.at(&e.selector)?, type_in(&e.selector, &e.text)).await?; }
        Ok(())
    }
    /// Clicks something that has an effect outside, and says what the page says then.
    #[verb("press", "Click")]
    async fn press(&self, selector: String, press: Step<Write>) -> Result<Seen> {
        self.send(press, click(&selector)).await?;
        let text = self.read(text_of("body")).await?.text;
        Ok(Seen { text, file: self.read(screenshot()).await?.file })
    }
}
