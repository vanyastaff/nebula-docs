use form::form;
#[form] struct Row { id: String }
#[form] struct Rows { #[ask(unique_by(nme))] rows: Vec<Row> }
fn main() {}
