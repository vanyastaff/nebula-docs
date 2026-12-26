use sdk::*;
form! {
    pub struct SetForm {
        item: Json,
        set: Vec<Field>,
    }
}
form! {
    pub struct Field {
        name: String,
        value: Json,
    }
}
#[component(Call, key = "core.set_fields", name = "Set fields", about = "Sets fields", config = SetForm)]
pub struct SetFields;
impl Call for SetFields {
    type Output = Json;
    async fn run(f: SetForm, _: &(), _: &Cx) -> Result<Json, Fault> {
        let mut item = f.item;
        for x in f.set {
            item.set(&format!("/{}", x.name), x.value);
        }
        Ok(item)
    }
}
