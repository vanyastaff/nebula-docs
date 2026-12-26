use nebula_form::*;
use nebula_form_derive::Form;
struct L;
impl Load for L {
    const ID: &'static str = "l";
    type Needs = (u32,);
    fn load(&self, _: (u32,), _: &Query, _: &Live) -> Result<Loaded, LoadFail> {
        Err(LoadFail::NotAllowed)
    }
}
#[derive(Form)]
#[form(id = "x", unreleased)]
struct X {
    schema: String,
    #[ask(loads(L(schema)))]
    table: String,
}
fn main() {}
