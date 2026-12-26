use form::form;
#[form] struct Paging { page: u32, size: u32 }
#[form] struct Search { size: String, #[flat] paging: Paging }
fn main() {}
