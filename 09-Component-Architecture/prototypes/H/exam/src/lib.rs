//! The components of the two judges, written again for B4. Each file is one that a plugin author would write; `contract.lock` holds their names.
use b::prelude::*;
pub mod airtable;
pub mod canary;
pub mod dns;
pub mod jira;
pub mod rabbit;
pub mod salesforce;
pub mod slack;
pub const ENTRIES: &[ComponentDefinition] = entries![lock "../contract.lock"; dns::DnsUpsert, canary::Canary, slack::OnMention, jira::MoveIssue, airtable::OnChange, rabbit::Rabbit, rabbit::OnMessage, salesforce::BulkLoad];
