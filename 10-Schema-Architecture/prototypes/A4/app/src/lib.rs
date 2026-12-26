pub mod datetime;
pub mod forms;
pub mod notify;
form::forms!(forms::t1::RequestInput, forms::t7::Filter, forms::mixed::Payout, notify::Notify, datetime::v2::DateTimeInput);
pub mod rich;
pub mod people;
