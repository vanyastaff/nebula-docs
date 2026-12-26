# Verdict 3, deciding

**The winner is B.** 81.3 to 76.8. I am 78 % sure; noise is about 3 points for each.
Build B4 with five pieces of A and one repair of mine. In a copy of B4 I compiled and ran two of the five (`closed()`, `.fresh()`) and the repair (a pass that only looks opens no secret).
**The other three were never compiled together with B:** the seal of the lock, `const METADATA` on `Component`, and hosts named by the owner of a login.

Code: `/tmp/final-three`. `A4`, `B4`: copies with my crate `mine` and `exam/tests/judge3.rs`. `G`: B4 with three grafts and the crate `contract` (section 5).
Marks: **[ran]**, **[read]**, **[paper]**. Everything is a prototype with fake servers in one process. Nothing was tried inside `nebula`.

## 1. What I checked
| | A4 | B4 |
|---|---|---|
| Suite | 85 pass | 108 pass |
| Wrong programs refused by rustc | 27 of 27 | 37 of 37 |
| E1, my probe: yes, the process dies in the `PUT`, then somebody cancels | right: promoted, no `DELETE` | **wrong: `PUT`, then `DELETE` of the release that had just gone to everybody** |
| E5, my probe: a hand-written read opens a secret typed into the form and returns it | got through; the card says "reads, as judge3.peek says" | got through; **the card says nothing** (`sends: []`). It needs a hand-written `impl Data`; the derive refuses |
| E6, the same probe: what the catalog says of the stranger | better: it names him | worse, see above |
| E7, my probe: published names changed one at a time | field, step and class refused; **address of a write and a new write compile without a word** | field, right, class, body key, address and new write all refused; a new optional body key passes, as it should |
| E10, my probe: a value and a source at one address | refused | refused |
| At rest | a secret typed into a component's form lay in clear in the frozen document | stored as a value of the type `Secret`; that type masks itself when printed, so my check is weak |

I did not rerun the numbers of the weeks; I only saw that both suites pass with them.

### My component: `refund_with_yes`
Read a charge. Above a limit, tell several chat rooms (each with its **own** connection) and wait a day for a person. Then send the money back under a key.
| | A4 | B4 |
|---|---|---|
| Lines, rustfmt width 100, defaults / `Max` | 80 / 68 | 84 / 67 |
| First design | **refused**: "`Room` is not plain data" | compiled |
| Second design | connections in one argument, rows that name them by text in another | not needed |
| Large, yes, crash after the first message | right; stops at a person after the crash | the same |
| No rooms at all | cannot be saved: "name at least one `http.api`" | works |
| What the catalog says | `tell: many Write`, `refund: one Once` | `POST /chat.postMessage`, second attempt is a second effect; `POST /v1/refunds`, the service knows a key |

**Four eyes.** I then wrote "the manager says yes, finance says yes, then the money goes". On A that is two arguments `AnswerAt<Yes>`. It compiles, and **one yes answered both questions and the `POST /wire` went out** [ran]. Nothing warned.
On B two `cx.ask` are two questions, and the money went after the second yes. A can refuse the second argument with one assertion, but then it cannot say this component at all.

## 2. What is still different, and the right answer
| # | Decision | Right | Evidence |
|---|---|---|---|
| 1 | Function with attribute, or struct with trait, as THE contract | **struct + trait (B)** | A4's own macro prints a struct, `impl Component` with `const KEY`, and `impl Action`. So the trait is the contract in both, and the function is a second way to write it. The owner wants `const KEY` on the trait; main has that trait, and 255 files that derive `Schema`. In main's plugins 47 form fields carry 60 doc lines and 165 attribute lines, 4.8 per field: that belongs on struct fields, not between the brackets of a signature |
| 2 | What a right names | **the request: `May<Charge>` (B)** | A's `Step<Once>` names a class. Changing `/v1/refunds` to `/v1/payouts` is silent in A's lock and card, and an error in B. Using it once and naming it by its field came from A; both have it now |
| 3 | A right as an argument, or a list above the form | **a field of the form (A's idea, in B4)** | settled: B4 gave up `#[sends]` |
| 4 | Wire plus foreign request, or typed operation plus gate | **operation plus gate (B)** | one concept for owner and stranger; A needs `Wire`, `Bring`, `Look` and `Step`. B also refuses, before sending, a request that differs from its announced line [its test, seen green]. In both a stranger can still lie |
| 5 | A question as an argument, or in the body | **in the body: `cx.ask(..).within(..)` (B)** | the four-eyes probe |
| 6 | Connections beside the form, or at any depth in it | **at any depth (B)** | my component; TRIAL S13 |
| 7 | What the lock holds | **B's lines, with A's seal** | the E7 probe. The mechanism is A's. A's seal lets rustc see a lost line; B sees that only when the hub compares with the last release |
| 8 | Saying that an opened thing may stay | **A: `closed()`** | the E1 probe; grafted, and the `DELETE` is gone [ran] |
| 9 | Where `*Metadata` is written | **A: `const METADATA` on `Component`** | in B4 the derive makes it from `///` and it holds only a name and a text. Main has version, icon, links, tags, categories and deprecation. The owner's rule says authors write it |
| 10 | Age of a letter | **A: `.fresh(header, 300)`** | grafted [ran] |
| 11 | Hosts a login may go to | **both** | B: the author of the login says it (`only "api.acme.io"`). A: the owner of the saved login says it. The second is what a tenant needs [paper on B] |
| 12 | Secrets in answers | **B: every answer is sealed** | A seals only a place the author names, and says so itself |

**No longer different:** stored form, stored requests with versions, lookup before a person, body from top to bottom over a wait, proof over raw bytes, one run per event id, `const KEY`.

## 3. Scores
| Criterion (weight) | A | B | One line of evidence |
|---|---:|---:|---|
| A author (20) | 8.0 | 7.5 | seven exam files: A 529, B 667 lines with defaults, 466 and 527 with `Max`. My component: level |
| B caught early (15) | 7.8 | 8.4 | A lets a new address, a new write and a doubled question through |
| C coverage (20) | 7.6 | 8.5 | A: no row with its own connection, no empty list of connections, no two questions |
| D stored data (15) | 8.2 | 8.6 | both lock names; B's lock also holds verb, path and body. A's seal is better |
| E durability, secrets (15) | 7.6 | 8.0 | A: one yes for two questions, a secret in clear. B: the `DELETE` after a promotion, a silent read that opens a secret |
| F Rust reality (10) | 7.0 | 8.0 | B is plain struct and trait with derives; in A attribute macros rewrite functions |
| G way from main (5) | 6.3 | 7.5 | both now rebase #1227; B also keeps a derived form as the unit |
| **Total of 100** | **76.8** | **81.3** | |

**The strongest case for A** is its length: 12 to 21 % shorter over the seven exam files. Judge 2 wrote that this would decide if A closed its holes, and A closed the four he named.
I still choose B for three reasons:
- The exam files carry no labels, help texts or widgets. Main's real forms do, and those lines are the same in both designs, so the relative gap shrinks.
- Part of the extra length is the request as a type. That is what puts verb and path before the reviewer and into the lock.
- Judge 1 wrote what would turn him to B: a type with a hand-written `const KEY`, A's lock, secrets the body cannot open, and a wait that keeps state, near A in length. B4 has these, except that my probe found a way to open a secret (closed in `G`), and "near" is arguable.

**What would change my mind:** ten real plugins ported in `nebula` where authors make more mistakes or need much more time with request types than with functions; or a `rustc` cost of B's debug builds that hurts at 1000 components (judge 2 measured a third more; I measured nothing).

## 4. In ten years
- **Stored:** a document with data and sources, a ledger row with a request, a lock file. It is the same in both, so a wrong choice here costs source code and not customers' data.
- **A plugin author writes** one struct, one `impl`, and a type for each write. The price is real: a value often stands in the form and again in the request. That is the one place where B is worse on "nothing written twice". Where form and request are the same, B's form is its own request.
- **A reviewer sees** in the lock's diff `sends refund keyed POST /v1/refunds`. In A he sees `/refund: step once` and has to read the body.
- **The project maintains** derives. With A it would maintain derives and function macros, and two ways to write each component. Do not add the function as sugar at the start: it can be added later without touching stored data, and it cannot be taken back.

## 5. The contract to build
Crate `G/contract`, run on `G`: the credential, connection, node and trigger below compile together against one lock and run (yes; a crash and a cancel; fresh, repeated and old letter). All 116 tests of `G` passed, and two that I added to `contract` afterwards pass too. My E5 probe is not among them: on `G` it no longer compiles, which was the aim.
**Never compiled together:** the lines marked `[paper]`. In `G`, `Kept` is called `Held` (a clash of names, a warning there), and signatures are shortened here.
```rust
// ── nebula-schema / nebula-component (Core) ──
pub trait Form: Sized { /* derived: shape and reader; holds data, needs, rights */ }
pub trait Data: Field + Clone { fn write(&self) -> Json; }          // derived; never a need, never a secret
pub trait Component: Form {
    const KEY: &'static str;                                        // identity, written once, by hand
    const METADATA: Metadata;                                       // [paper] today the derive makes it from `///`
    const VERSION: u32 = 1;  const UPGRADES: &'static [Upgrade] = &[];  const WAS: &'static [&'static str] = &[];
    const OFFERS: &'static [Offer<LiveOf<Self>>] = &[];             // abilities, and the hosts they may serve
    type Gives: Kind<Self>;                                         // T | Page | Batch | Pick | Started | Wait | Turn | New | Attached | Streamed | Open | Pooled | Scope | Grant | Consented
    fn run(self, cx: Cx<Self>) -> impl Future<Output = Result<Self::Gives>> + Send;
}
pub struct Definition { /* key, metadata, shape, sends, kind */ }   // only the runtime makes it
pub struct Use<A: ?Sized + Ability>;                                // a need, at any depth of the form
pub struct Rows<T> { pub rows: Vec<Row<T>> }                        // named rows that may hold needs
pub struct May<W>;                                                  // the right to send one W; `send` uses it up
pub struct Secret;                                                  // opened only by a pass that sends, or while signing
pub trait Operation: Data {                                         // one request as data, from any crate
    const KEY: &'static str;  const VERSION: u32 = 1;  const UPGRADES: &'static [Upgrade] = &[];
    type Live: ?Sized;  type Does: Does;  type Out: Field;          // Looks | Claims | Same | Keyed | Never
    async fn send(self, live: &Self::Live, pass: &Pass<Self::Does>) -> Result<Answer<Self::Out>, Miss>;
    async fn find(self, live: &Self::Live, pass: &Pass<Claims>) -> Result<Found<Self::Out>, Miss>;
}
impl<C: Component> Cx<C> {
    async fn look<O: Operation<Does = Looks>>(&self, on: &impl Reach<O::Live>, ask: O) -> Result<O::Out>;
    async fn send<W: Write>(&self, may: May<W>, on: &impl Reach<LiveFor<W>>, ask: &W) -> Result<W::Out>;
    async fn send_each<W: Write>(&self, may: &May<W>, key: impl Display, on: &impl Reach<LiveFor<W>>, ask: &W) -> Result<W::Out>;
    fn later<W: Write>(&self, may: &May<W>, on: &impl Reach<LiveFor<W>>, ask: &W) -> Result<Later>;   // must bear a repeat
    fn hold(&self, end: Later) -> Kept;                             // from A; `Kept::closed(self)`: it may stay
    fn ask(&self, text: impl Into<String>) -> Question<F>;          // .answer() | .within(seconds); also cx.sleep(seconds)
}
pub trait Hook: Component { const PROOF: Proof;  const PASTE: &'static str = "";  type Sub: Data;  type Event: Event;
    fn secret(&self) -> Option<&Secret>;  async fn accept(self, sub: &Self::Sub, l: Letter, cx: &Ops<Self>) -> Result<Heard<Self::Event>>; }
// [paper] first line of contract.lock: A's seal, checked by rustc. [paper] hosts named by the owner of a saved login, beside `only`.

// ── credential ──
#[derive(Form)] pub struct ShopKey { key: Secret }
#[derive(Gated)] pub struct Signer { key: Secret }
impl SignHttp for Signer { fn sign(&self, h: &mut Headers) { h.push(("x-shop-key".into(), self.key.expose(h).into())) } }
impl Component for ShopKey { const KEY: &'static str = "shop.key"; type Gives = Grant<Signer>;
    const OFFERS: &'static [Offer<Signer>] = offers![dyn SignHttp, only "api.shop.test"];
    async fn run(self, _: Cx<Self>) -> Result<Grant<Signer>> { Ok(Grant { secret: Signer { key: self.key }, until: None }) } }
// ── connection ──
#[derive(Form)] pub struct Shop { base_url: String, #[form(host = "base_url")] auth: Auth }     // Auth: an enum, each case with its own need
impl Component for Shop { const KEY: &'static str = "shop.api"; type Gives = Open<HttpClient>;
    async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.base_url, self.auth))) } }
// ── node ──
#[derive(Data)] pub struct Reserved { id: String }   #[derive(Data)] pub struct Go { ship: bool }
#[derive(Write)] #[http(POST "/reservations", keyed, gives = Reserved)] pub struct Reserve { sku: String }
#[derive(Write)] #[http(PUT "/reservations/{id}/ship", same)] pub struct Ship { id: String }
#[derive(Write)] #[http(DELETE "/reservations/{id}", same)] pub struct Release { id: String }
#[derive(Form)] pub struct ShipAfterYes { shop: Use<Shop>, sku: String, reserve: May<Reserve>, ship: May<Ship>, release: May<Release> }
impl Component for ShipAfterYes { const KEY: &'static str = "shop.ship_after_yes"; type Gives = Wait<Go, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Go, String>> {
        let id = cx.send(self.reserve, &self.shop, &Reserve { sku: self.sku }).await?.id;
        let release = Release { id: id.clone() };
        let open = cx.hold(cx.later(&self.release, &self.shop, &release)?);
        if cx.ask("Ship it?").within(3600).await?.is_some_and(|go| go.ship) {
            cx.send(self.ship, &self.shop, &Ship { id }).await?;
            open.closed();
            return Ok(Wait::done("shipped".into()));
        }
        cx.send(self.release, &self.shop, &release).await?; Ok(Wait::done("released".into()))
    } }
// ── trigger ──
#[derive(Data)] pub struct Order { #[id] id: String, sku: String }
#[derive(Form)] pub struct OnOrder { signing_secret: Secret, sku: Option<String> }
impl Component for OnOrder { const KEY: &'static str = "shop.on_order"; type Gives = Attached<()>;
    async fn run(self, _: Cx<Self>) -> Result<Attached<()>> { Ok(Attached::pasted(())) } }
impl Hook for OnOrder { type Sub = (); type Event = Order; const PASTE: &'static str = "Shop > Settings > Webhooks";
    const PROOF: Proof = Proof::hmac("x-shop-sign").prefix("v1=").over(|l| format!("{}.{}", l.header("x-shop-time"), l.raw)).fresh("x-shop-time", 300);
    fn secret(&self) -> Option<&Secret> { Some(&self.signing_secret) }
    async fn accept(self, _: &(), l: Letter, _: &Ops<Self>) -> Result<Heard<Order>> { let o: Order = l.read()?;
        Ok(if self.sku.is_none_or(|s| s == o.sku) { Heard::Events(vec![o]) } else { Heard::Nothing }) } }
pub const ENTRIES: &[Definition] = entries![lock "../contract.lock"; ShopKey, Shop, ShipAfterYes, OnOrder];
```
I also let the process die after the answer to `ship` was stored and before the run was, and then cancelled: one `PUT`, no `DELETE` [ran].

## 6. For the owner, before code
1. **May an open request rest in the ledger?** Main says "digest it, never store it" (`crates/resource/src/call/journal.rs:335`). Both finalists need it stored, sealed, until the row closes. I advise yes.
2. **Must a renamed body key raise `VERSION`?** The exam demanded an error, and B gives one. But for `#[http]` writes the stored thing is the finished request, not the struct (B.md 1b), so no document breaks. I advise: show the line in the lock's diff, and force a version only for typed operations that are stored as themselves.
3. **Is a plugin without a lock refused by the hub,** and does CI compare with the last release? Without that, the lock protects only the careful.

## 7. Limits
One judge, one component, one variant of it, five probes. The four-eyes hole and the hole of `hold` are both small in code; I weighed the first more because its repair takes the component away, while the second was closed in a few lines.
No Postgres, no second worker, no real service. A's side got no grafts from me, so its holes stand as delivered.
