use nebula_form::*;
use nebula_form_derive::Form;
struct L;
impl Load for L {
    const ID: &'static str = "l";
    type Needs = (Secret,);
    fn load(&self, _: (Secret,), _: &Query, _: &Live) -> Result<Loaded, LoadFail> {
        Err(LoadFail::NotAllowed)
    }
}
fn main() {}
