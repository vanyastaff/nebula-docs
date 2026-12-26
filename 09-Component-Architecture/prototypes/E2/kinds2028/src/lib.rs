//! 2028: a vote. A marker, an author trait and one impl, in a crate `action`, `engine` and the old plugins never heard of.
use action::{Cx, NodeKind, Step, Until, Wake};
use component::{BoxFut, Bound, Component, Fault, Form, Json, Kind, Metadata, Shape, form};
pub struct Vote;
impl Kind for Vote { const NAME: &'static str = "vote"; }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = Vote`, but does not implement `Voting`")]
pub trait Voting: Component<Kind = Vote> { type Ballot: Form; type Output: Form; const VOICES: usize; fn count(form: Self::Config, ballots: Vec<Self::Ballot>) -> Self::Output; }
impl<C: Voting> NodeKind<C> for Vote {
    fn output() -> Shape { C::Output::shape() } fn event() -> Shape { C::Ballot::shape() }
    fn step<'a>(form: C::Config, _: &'a Bound, state: Json, wake: Wake, _: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let mut in_: Vec<Json> = if wake == Wake::First { vec![] } else { Vec::read(&state)? };
        if let Wake::Event(b) = wake { in_.push(b) }
        if in_.len() < C::VOICES { return Ok(Step::Sleep { state: in_.write(), until: Until::Post }) }
        Ok(Step::Done(C::count(form, in_.iter().map(C::Ballot::read).collect::<Result<_, _>>()?).write()))
    }) }
}
form! { pub struct Topic { text: String } }
pub struct Board;
impl Component for Board { type Kind = Vote; type Config = Topic; type Needs = (); const KEY: &'static str = "vote.board"; fn metadata() -> Metadata { Metadata::new("Board vote", "Two of three") } }
impl Voting for Board { type Ballot = bool; type Output = bool; const VOICES: usize = 3; fn count(_: Topic, b: Vec<bool>) -> bool { b.iter().filter(|x| **x).count() >= 2 } }
