//! The rich end: loaders, columns that come at run time, dates, decimals, files, flat groups,
//! computed alternatives, change forms, open outputs.
use crate::Postgres;
use nebula_form::serde_json::{Value, json};
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;

/// T6: connection -> schema -> table -> columns, all with the connection chosen in this form.
pub mod t6 {
    use super::*;
    pub struct Schemas;
    impl Load for Schemas {
        const ID: &'static str = "postgres.schemas";
        type Needs = (Use<Postgres>,);
        fn load(&self, (db,): Self::Needs, q: &Query, live: &Live) -> Result<Loaded, LoadFail> {
            Ok(page(live.of(&db)?.0.keys().cloned(), q))
        }
    }
    pub struct Tables;
    impl Load for Tables {
        const ID: &'static str = "postgres.tables";
        type Needs = (Use<Postgres>, String);
        fn load(
            &self,
            (db, schema): Self::Needs,
            q: &Query,
            live: &Live,
        ) -> Result<Loaded, LoadFail> {
            let tables = live
                .of(&db)?
                .0
                .get(&schema)
                .ok_or(LoadFail::Down("no such schema".into()))?;
            Ok(page(tables.keys().cloned(), q))
        }
    }
    /// The columns are a form: they are checked, compared and stored like any other.
    pub struct Columns;
    impl Load for Columns {
        const ID: &'static str = "postgres.columns";
        type Needs = (Use<Postgres>, String, String);
        fn load(
            &self,
            (db, schema, table): Self::Needs,
            _: &Query,
            live: &Live,
        ) -> Result<Loaded, LoadFail> {
            let columns = live
                .of(&db)?
                .0
                .get(&schema)
                .and_then(|s| s.get(&table))
                .ok_or(LoadFail::Down("no such table".into()))?;
            Ok(Loaded::Shape(columns_form(columns)?))
        }
    }
    pub fn columns_form(columns: &[(String, &'static str)]) -> Result<Form, LoadFail> {
        let one = |(k, is): &(String, &str)| match is.strip_suffix('?') {
            Some(is) => json!({"key": k, "absent": "nothing", "shape": {"is": is}}),
            None => json!({"key": k, "shape": {"is": is}}),
        };
        Form::from_json(&json!({"record": columns.iter().map(one).collect::<Vec<_>>()}))
            .map_err(LoadFail::Down)
    }
    /// Three to a page; `next` is the last name.
    fn page(all: impl Iterator<Item = String>, q: &Query) -> Loaded {
        let mut all: Vec<String> = all.filter(|n| n.contains(&q.search)).collect();
        if let Some(v) = &q.label_of {
            all.retain(|n| *v == *n.as_str())
        }
        all.retain(|n| q.page.as_ref().is_none_or(|p| n > p));
        let next = (all.len() > 3).then(|| all[2].clone());
        all.truncate(3);
        Loaded::Page {
            offers: all
                .into_iter()
                .map(|n| Offer {
                    label: format!("Table {n}"),
                    value: json!(n),
                })
                .collect(),
            next,
        }
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Sort {
        pub column: String,
        #[ask(absent = false)]
        pub down: bool,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "postgres.append", unreleased)]
    pub struct Append {
        pub db: Use<Postgres>,
        #[ask(loads(Schemas(db)))]
        pub schema: String,
        #[ask(loads(Tables(db, schema)))]
        pub table: String,
        #[ask(loads(Columns(db, schema, table)))]
        pub row: Cells,
        /// A loader in a row, with needs outside of it.
        #[ask(loads(column: Tables(db, schema)))]
        pub sort: Vec<Sort>,
    }
}
/// T12: days in order, exact amounts in order, a file.
pub mod t12 {
    use super::*;
    use chrono::{DateTime, FixedOffset, NaiveDate};
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(
        id = "invoice",
        unreleased,
        rule(ordered(issued, due)),
        rule(ordered(paid, total)),
        rule(ordered(sent, seen))
    )]
    pub struct Invoice {
        #[ask(label = "Issued on")]
        pub issued: NaiveDate,
        #[ask(label = "Due on")]
        pub due: NaiveDate,
        pub sent: Option<DateTime<FixedOffset>>,
        pub seen: Option<DateTime<FixedOffset>>,
        #[ask(absent = Decimal::new("0").unwrap_or_else(|| unreachable!()))]
        pub paid: Decimal,
        #[ask(check(between("0.01", "1000000000000000000000")))]
        pub total: Decimal,
        #[ask(accept("application/pdf", "image/*"), max_size = 5_000_000)]
        pub scan: Option<File>,
    }
}
/// C8: two groups used by many forms, without a level of their own.
pub mod flat {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(rule(ordered(from, to)))]
    pub struct Page {
        #[ask(absent = 0)]
        pub from: u32,
        #[ask(absent = 100)]
        pub to: u32,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "list.items", unreleased)]
    pub struct List {
        pub folder: String,
        #[ask(flat)]
        pub page: Page,
        #[ask(when(page.to == 7u32))]
        pub why_seven: Option<String>,
    }
}
/// T4 with a computed enum: the code matches, and no arm is impossible (from Computed arms).
pub mod tune {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(computed)]
    pub enum Tune {
        Thinking {
            effort: String,
            budget: Option<u32>,
        },
        Sampling {
            #[ask(absent = 1.0, limit = 0.0..=2.0)]
            temperature: f64,
        },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "llm.tuned", unreleased)]
    pub struct Chat {
        pub model: String,
        #[ask(case(Thinking: when(model.matches("^o[0-9]")), Sampling: otherwise))]
        pub tune: Tune,
    }
}
/// S15: one struct for create, update, read and output.
pub mod contact {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "crm.contact", unreleased)]
    pub struct Contact {
        #[ask(label = "Name")]
        pub name: String,
        pub phone: Option<String>,
        #[ask(absent = 1, limit = 1..=5)]
        pub stars: u32,
        pub token: Secret,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "crm.contact.update", unreleased)]
    pub struct Update {
        pub id: u64,
        pub change: Changed<Contact>,
    }
    #[derive(Debug, Clone, PartialEq)]
    pub struct Out(pub Shown<Contact>);
}
/// T14: an output with a known and an open part.
pub mod t14 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "http.response", unreleased)]
    pub struct Response {
        pub status: u16,
        pub body: Body,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Body {
        pub id: u64,
        #[ask(rest)]
        pub more: BTreeMap<String, Value>,
    }
}
