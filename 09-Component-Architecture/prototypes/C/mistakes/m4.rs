// a connection in a numbered list, and in a stop
#![allow(unused)]
#[macro_use] extern crate stops;
use stops::{contract::*, nodes::{jobs::{Submit, GetRun, RunState, Submitted0}, connections::*, wires::*, Query, Charge}};
form! { pub struct Fan { targets: Vec<Use<Database>> } }
stops! { pub enum FanStops / FanAt for Fan { Doing { db: Use<Database> } => Call<Query> } }
