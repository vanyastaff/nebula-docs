use form::{Kind, Laws, Lit, Word};
static MINE: Word = Word::limit("range", &[Kind::Int], Laws { test: |_, _| Some(true), implies: |a, b| a == b, schema: |_, _| None, args: |_| true });
fn main() {}
