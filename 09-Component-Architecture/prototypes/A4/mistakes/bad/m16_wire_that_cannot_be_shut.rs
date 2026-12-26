//! A wire that says nothing about revoke.
#![allow(unused, dead_code)]
use nb_sdk::*;
#[derive(Form)] pub struct Look { key: String }
impl Ask for Look { type Answer = Json; }
pub struct Mem; pub struct To; impl Target for To { type Wire = Mem; fn place(&self) -> String { String::new() } }
impl Wire for Mem { const KEY: &'static str = "mem"; type Target = To; type Client = (); type Read = Look; type Write = Look; type Keyed = NoKey<Json>;
    async fn open(_: To, _: &Pass) -> Result<()> { Ok(()) }
    async fn read(_: &(), _: Look, _: &Pass) -> Result<Json, Miss> { Ok(Json::Null) }
    async fn write(_: &(), _: Put<Mem>, _: &Pass) -> Result<Json, Miss> { Ok(Json::Null) } }
fn main() {}
