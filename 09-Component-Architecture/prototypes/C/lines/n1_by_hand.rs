#[derive(Data)]
pub struct SetFields {
    base: Value,
    set: Vec<Pair>,
}
impl Transform for SetFields {
    const KEY: &'static str = "core.set_fields";
    type Output = Value;
    fn metadata() -> Metadata {
        Metadata::new("Set fields", "Adds or replaces fields")
    }
    fn make(self) -> Result<Value, Fault> {
        Ok(self.base.with_all(self.set))
    }
}
