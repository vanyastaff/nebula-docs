//! The exam of extra time: the judges' components (dns, canary, slack: judge 1; jira, airtable, rabbit, salesforce: judge 2), written again on A4, and two of my own.
pub mod airtable;
pub mod bulk;
pub mod by_hand;
pub mod canary;
pub mod dns;
pub mod jira;
pub mod rabbit;
pub mod remind;
pub mod salesforce;
pub mod slack;
pub const ALL: [nb_sdk::Plugin; 9] = [airtable::PLUGIN, bulk::PLUGIN, canary::PLUGIN, dns::PLUGIN, jira::PLUGIN, rabbit::PLUGIN, remind::PLUGIN, salesforce::PLUGIN, slack::PLUGIN];
