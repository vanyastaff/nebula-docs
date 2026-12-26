#[derive(Data)]
pub struct SetFields {
    base: Value,
    set: Vec<Pair>,
}
#[transform(key = "core.set_fields", name = "Set fields")]
impl SetFields {
    fn make(self) -> Result<Value, Fault> {
        Ok(self.base.with_all(self.set))
    }
}
