//! The form is an immutable document named by its content. A Rust type is the source of the form
//! of today; the sealed documents are the source of every form that was. `plan` is the one
//! operation between two forms.
#[cfg(test)]
mod agree;
mod audit;
mod cases;
mod check;
mod decimal;
mod duration;
mod file;
mod form;
mod kinds;
#[cfg(test)]
mod law;
#[cfg(test)]
mod law_check;
mod lint;
mod loads;
mod patch;
mod plan;
mod save;
mod seal;
mod shelf;
mod speech;
mod strict;
mod table;
mod take;
mod time;
mod tree;
mod vault;
mod view;
mod words;
pub use audit::*;
pub use cases::assert_admitted;
pub use check::*;
pub use decimal::*;
pub use file::*;
pub use form::*;
pub use kinds::*;
pub use lint::{advise, lint};
pub use loads::*;
pub use patch::{Changed, Shown};
pub use plan::*;
pub use save::*;
#[doc(hidden)]
pub use serde_json;
pub use shelf::*;
pub use speech::*;
pub use strict::*;
pub use table::*;
pub use take::*;
pub use tree::*;
pub use vault::*;
pub use view::*;
pub use words::*;
