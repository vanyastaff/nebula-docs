//! A stranger's plugin: two checks and a kind. It uses only what `form` shows to everybody.
use form::{Laws, Dec, Defect, Fact, Form, Heard, Kind, Lit, Node, Ref, Refusal, Seq, Shape, Str, Word};

/// The word: what it fits, and its three laws.
pub static IBAN_WORD: Word = Word::limit("acme.iban@1", &[Kind::Text], Laws {
    test: |of, n| match n { Node::Text(s) => Some(iban(s) && match of { Lit::Text(c) => s.starts_with(&**c), _ => true }), _ => None },
    implies: |a, b| *b == Lit::Null || a == b,
    schema: |_, _| None,
    args: |a| matches!(a, Lit::Null | Lit::Text(_)),
});
/// `with(acme::IBAN)`, `with(acme::iban_of("DE"))`
pub const IBAN: Fact = Fact { word: Heard::Known(&IBAN_WORD), arg: Lit::Null };
pub const fn iban_of(country: &'static str) -> Fact { Fact { word: Heard::Known(&IBAN_WORD), arg: Lit::Text(Str::S(country)) } }
/// Only the editor looks at it.
pub static MAP_WORD: Word = Word::view("acme.map_picker@1");
pub const MAP: Fact = Fact { word: Heard::Known(&MAP_WORD), arg: Lit::List(Seq::S(&[Lit::Int(52), Lit::Int(13)])) };

fn iban(s: &str) -> bool {
    let s: String = s.chars().filter(|c| *c != ' ').collect();
    if !(15..=34).contains(&s.len()) || !s.chars().all(|c| c.is_ascii_alphanumeric()) { return false }
    let mut m = 0u32;
    for c in s[4..].chars().chain(s[..4].chars()) { let d = c.to_digit(36).unwrap_or(0); m = (m * if d > 9 { 100 } else { 10 } + d) % 97 }
    m == 1
}

/// A kind over text: the code gets a parsed value, an old client gets a text field.
#[derive(Debug, Clone, PartialEq)]
pub struct Cron { pub minute: String, pub rest: String }
fn parse(s: &str) -> Result<Cron, Refusal> {
    let p: Vec<&str> = s.split_whitespace().collect();
    if p.len() != 5 { return Err(Refusal { code: Str::S("acme.cron@1"), args: Lit::List(vec![Lit::Int(5), Lit::Int(p.len() as i128)].into()) }) }
    Ok(Cron { minute: p[0].into(), rest: p[1..].join(" ") })
}
pub fn admit(n: &Node) -> Result<Option<Dec>, Refusal> { match n { Node::Text(s) => parse(s).map(|_| None), _ => Ok(None) } }
impl Form for Cron {
    const KIND: Kind = Kind::Text;
    const NAME: &'static str = "acme.cron@1";
    const SHAPE: &'static Shape = &Shape::Named { id: Str::S("acme.cron@1"), over: Ref::Const(&Shape::Text), unit: Str::S(""), admit: Some(admit) };
    fn take(n: Node) -> Result<Self, Defect> { parse(&n.text()?).map_err(|_| Defect("cron".into())) }
}
pub static WORDS: &[&Word] = &[&IBAN_WORD, &MAP_WORD];
pub static KINDS: &[&Shape] = &[Cron::SHAPE];
/// The plugin's own sentences.
pub static RU: &[(&str, &str)] = &[("acme.iban@1", "Это не номер IBAN ({all})."), ("acme.cron@1", "Нужно пять полей, а не {1}.")];
