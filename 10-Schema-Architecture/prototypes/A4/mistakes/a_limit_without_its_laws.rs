use form::{Kind, Laws, Word};
static W: Word = Word::limit("x.odd@1", &[Kind::Int], Laws { test: |_, _| None });
fn main() {}
