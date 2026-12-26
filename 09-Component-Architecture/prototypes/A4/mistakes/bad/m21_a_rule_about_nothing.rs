use nb_sdk::*;
#[verb("x", "X")] fn x(#[when(tunnel)] host_key: Option<String>, via: Option<String>) -> Result<()> { let _ = (host_key, via); Ok(()) }
pub const V: &[Entry] = &[verb::<x>()];
fn main() {}
