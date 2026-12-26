// a call that is not on the card
#![allow(unused)]
#[macro_use] extern crate stops;
use stops::{contract::*, nodes::{jobs::{Submit, GetRun, RunState, Submitted0}, connections::*, wires::*, Query, Charge}};
form! { pub struct Pay { stripe: Use<Stripe> } }
stops! { pub enum PayStops / PayAt for Pay { Paid => Call<Charge> } }
stops! { pub enum HiddenStops / HiddenAt for Pay { Extra => Call<Charge> } }
impl Steps for Pay {
    const KEY: &'static str = "x.pay"; type Stops = PayStops; type Output = ();
    fn metadata() -> Metadata { Metadata::new("", "") }
    fn run(&self, past: &mut Past<Self>) -> Result<(), Halt> { past.step::<Extra>(|| self.stripe.call(Charge { customer: String::new(), cents: 1 }))??; Ok(()) }
}

