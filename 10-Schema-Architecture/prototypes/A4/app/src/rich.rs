//! The rich end: what only a running service knows, dates and money, files.
use form::{Component, Cx, Date, Decimal, File, Form, Got, Instant, Loaded, Loads, Opens, Opt, Page, Refusal, Use, column, form};
use std::cell::Cell;
/// A stand-in for the service: two spreadsheets, their tabs and columns; it counts how often it is asked.
#[derive(Default)]
pub struct Api { pub calls: Cell<u32>, pub renamed: Cell<bool>, pub down: Cell<bool> }
pub struct Google;
impl Component for Google { const KEY: &'static str = "google"; }
impl Opens for Google { type Live = Api; }
impl Api {
    fn list(&self, all: &[(&str, &str)], page: &Page) -> Result<Got, Refusal> {
        self.calls.set(self.calls.get() + 1);
        if self.down.get() { return Err(Refusal { code: "timeout".into(), args: form::Lit::Null }) }
        let hit: Vec<_> = all.iter().filter(|o| page.label_of.as_ref().map_or(o.1.contains(&page.search), |v| v == o.0)).collect();
        let from = page.after.as_ref().and_then(|a| a.parse().ok()).unwrap_or(0);
        let rows: Vec<_> = hit.iter().skip(from).take(page.limit).map(|o| Opt { value: o.0.into(), label: o.1.into() }).collect();
        let next = (from + rows.len() < hit.len()).then(|| (from + rows.len()).to_string());
        Ok(Got::Options { rows, next })
    }
}
#[form]
pub struct SheetsOf { pub login: Use<Google> }
pub struct Sheets;
impl Loads for Sheets {
    const ID: &'static str = "google.sheets"; type Query = SheetsOf;
    fn load(cx: &Cx<'_>, q: SheetsOf, page: &Page) -> Result<Got, Refusal> { cx.open(&q.login)?.list(&[("s1", "Budget 2026"), ("s2", "Budget 2027"), ("s3", "Guests")], page) }
}
#[form]
pub struct TabsOf { pub login: Use<Google>, pub sheet: String }
pub struct Tabs;
impl Loads for Tabs {
    const ID: &'static str = "google.tabs"; type Query = TabsOf;
    fn load(cx: &Cx<'_>, q: TabsOf, page: &Page) -> Result<Got, Refusal> { cx.open(&q.login)?.list(if q.sheet == "s3" { &[("t9", "Names")] } else { &[("t1", "January"), ("t2", "February")] }, page) }
}
#[form]
pub struct ColumnsOf { pub login: Use<Google>, pub sheet: String, pub tab: String }
pub struct Columns;
impl Loads for Columns {
    const ID: &'static str = "google.columns"; type Query = ColumnsOf;
    fn load(cx: &Cx<'_>, q: ColumnsOf, _: &Page) -> Result<Got, Refusal> {
        let live = cx.open(&q.login)?; live.calls.set(live.calls.get() + 1);
        let sum = if live.renamed.get() { "total" } else { "sum" };
        Ok(Got::Fields(vec![column("who", "Who", String::SHAPE, form::Absent::Refused), column(sum, "Sum", <f64 as Form>::SHAPE, form::Absent::Null), column("day", "Day", Date::SHAPE, form::Absent::Null)]))
    }
}
#[form("sheets.append")]
#[derive(Debug)]
pub struct Append {
    pub login: Use<Google>,
    #[ask(from(Sheets, login))]
    pub spreadsheet: String,
    #[ask(from(Tabs, login, sheet = spreadsheet))]
    pub tab: String,
    #[ask(from(Columns, login, sheet = spreadsheet, tab))]
    pub row: Loaded,
}
pub static SOURCES: &[form::SourceRow] = &[form::SourceRow::of::<Sheets>(), form::SourceRow::of::<Tabs>(), form::SourceRow::of::<Columns>()];

#[form("invoice.send", ordered(from, until), ordered(net, gross))]
#[derive(Debug, PartialEq)]
pub struct Invoice {
    pub from: Date,
    pub until: Option<Date>,
    pub send_at: Option<Instant>,
    pub net: Decimal,
    #[ask(range = 0.01..=99999.99)]
    pub gross: Decimal,
    #[ask(default = 0.19, range = 0.0..=0.5)]
    pub tax: f64,
    #[ask(accept = ["application/pdf", "image/*"], size = 1..=5_000_000)]
    pub scan: Option<File>,
}
