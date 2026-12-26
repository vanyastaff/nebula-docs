#![allow(dead_code)]
#[form::form("t0")]
pub struct T0 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t1")]
pub struct T1 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t2")]
pub struct T2 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t3")]
pub struct T3 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t4")]
pub struct T4 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t5")]
pub struct T5 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t6")]
pub struct T6 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t7")]
pub struct T7 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t8")]
pub struct T8 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t9")]
pub struct T9 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t10")]
pub struct T10 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t11")]
pub struct T11 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t12")]
pub struct T12 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t13")]
pub struct T13 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t14")]
pub struct T14 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t15")]
pub struct T15 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t16")]
pub struct T16 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t17")]
pub struct T17 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t18")]
pub struct T18 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t19")]
pub struct T19 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t20")]
pub struct T20 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t21")]
pub struct T21 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t22")]
pub struct T22 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t23")]
pub struct T23 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t24")]
pub struct T24 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t25")]
pub struct T25 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t26")]
pub struct T26 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t27")]
pub struct T27 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t28")]
pub struct T28 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t29")]
pub struct T29 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t30")]
pub struct T30 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t31")]
pub struct T31 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t32")]
pub struct T32 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t33")]
pub struct T33 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t34")]
pub struct T34 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t35")]
pub struct T35 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t36")]
pub struct T36 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t37")]
pub struct T37 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t38")]
pub struct T38 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t39")]
pub struct T39 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t40")]
pub struct T40 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t41")]
pub struct T41 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t42")]
pub struct T42 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t43")]
pub struct T43 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t44")]
pub struct T44 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t45")]
pub struct T45 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t46")]
pub struct T46 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t47")]
pub struct T47 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t48")]
pub struct T48 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t49")]
pub struct T49 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t50")]
pub struct T50 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t51")]
pub struct T51 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t52")]
pub struct T52 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t53")]
pub struct T53 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t54")]
pub struct T54 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t55")]
pub struct T55 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t56")]
pub struct T56 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t57")]
pub struct T57 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t58")]
pub struct T58 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t59")]
pub struct T59 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t60")]
pub struct T60 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t61")]
pub struct T61 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t62")]
pub struct T62 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t63")]
pub struct T63 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t64")]
pub struct T64 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t65")]
pub struct T65 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t66")]
pub struct T66 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t67")]
pub struct T67 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t68")]
pub struct T68 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t69")]
pub struct T69 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t70")]
pub struct T70 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t71")]
pub struct T71 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t72")]
pub struct T72 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t73")]
pub struct T73 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t74")]
pub struct T74 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t75")]
pub struct T75 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t76")]
pub struct T76 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t77")]
pub struct T77 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t78")]
pub struct T78 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t79")]
pub struct T79 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t80")]
pub struct T80 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t81")]
pub struct T81 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t82")]
pub struct T82 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t83")]
pub struct T83 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t84")]
pub struct T84 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t85")]
pub struct T85 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t86")]
pub struct T86 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t87")]
pub struct T87 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t88")]
pub struct T88 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t89")]
pub struct T89 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t90")]
pub struct T90 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t91")]
pub struct T91 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t92")]
pub struct T92 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t93")]
pub struct T93 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t94")]
pub struct T94 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t95")]
pub struct T95 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t96")]
pub struct T96 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t97")]
pub struct T97 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t98")]
pub struct T98 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t99")]
pub struct T99 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t100")]
pub struct T100 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t101")]
pub struct T101 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t102")]
pub struct T102 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t103")]
pub struct T103 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t104")]
pub struct T104 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t105")]
pub struct T105 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t106")]
pub struct T106 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t107")]
pub struct T107 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t108")]
pub struct T108 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t109")]
pub struct T109 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t110")]
pub struct T110 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t111")]
pub struct T111 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t112")]
pub struct T112 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t113")]
pub struct T113 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t114")]
pub struct T114 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t115")]
pub struct T115 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t116")]
pub struct T116 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t117")]
pub struct T117 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t118")]
pub struct T118 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t119")]
pub struct T119 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t120")]
pub struct T120 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t121")]
pub struct T121 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t122")]
pub struct T122 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t123")]
pub struct T123 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t124")]
pub struct T124 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t125")]
pub struct T125 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t126")]
pub struct T126 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t127")]
pub struct T127 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t128")]
pub struct T128 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t129")]
pub struct T129 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t130")]
pub struct T130 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t131")]
pub struct T131 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t132")]
pub struct T132 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t133")]
pub struct T133 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t134")]
pub struct T134 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t135")]
pub struct T135 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t136")]
pub struct T136 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t137")]
pub struct T137 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t138")]
pub struct T138 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t139")]
pub struct T139 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t140")]
pub struct T140 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t141")]
pub struct T141 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t142")]
pub struct T142 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t143")]
pub struct T143 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t144")]
pub struct T144 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t145")]
pub struct T145 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t146")]
pub struct T146 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t147")]
pub struct T147 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t148")]
pub struct T148 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t149")]
pub struct T149 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t150")]
pub struct T150 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t151")]
pub struct T151 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t152")]
pub struct T152 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t153")]
pub struct T153 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t154")]
pub struct T154 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t155")]
pub struct T155 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t156")]
pub struct T156 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t157")]
pub struct T157 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t158")]
pub struct T158 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t159")]
pub struct T159 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t160")]
pub struct T160 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t161")]
pub struct T161 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t162")]
pub struct T162 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t163")]
pub struct T163 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t164")]
pub struct T164 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t165")]
pub struct T165 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t166")]
pub struct T166 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t167")]
pub struct T167 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t168")]
pub struct T168 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t169")]
pub struct T169 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t170")]
pub struct T170 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t171")]
pub struct T171 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t172")]
pub struct T172 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t173")]
pub struct T173 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t174")]
pub struct T174 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t175")]
pub struct T175 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t176")]
pub struct T176 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t177")]
pub struct T177 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t178")]
pub struct T178 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t179")]
pub struct T179 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t180")]
pub struct T180 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t181")]
pub struct T181 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t182")]
pub struct T182 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t183")]
pub struct T183 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t184")]
pub struct T184 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t185")]
pub struct T185 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t186")]
pub struct T186 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t187")]
pub struct T187 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t188")]
pub struct T188 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t189")]
pub struct T189 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t190")]
pub struct T190 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t191")]
pub struct T191 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t192")]
pub struct T192 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t193")]
pub struct T193 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t194")]
pub struct T194 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t195")]
pub struct T195 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t196")]
pub struct T196 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t197")]
pub struct T197 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t198")]
pub struct T198 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t199")]
pub struct T199 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t200")]
pub struct T200 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t201")]
pub struct T201 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t202")]
pub struct T202 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t203")]
pub struct T203 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t204")]
pub struct T204 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t205")]
pub struct T205 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t206")]
pub struct T206 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t207")]
pub struct T207 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t208")]
pub struct T208 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t209")]
pub struct T209 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t210")]
pub struct T210 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t211")]
pub struct T211 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t212")]
pub struct T212 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t213")]
pub struct T213 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t214")]
pub struct T214 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t215")]
pub struct T215 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t216")]
pub struct T216 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t217")]
pub struct T217 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t218")]
pub struct T218 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t219")]
pub struct T219 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t220")]
pub struct T220 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t221")]
pub struct T221 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t222")]
pub struct T222 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t223")]
pub struct T223 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t224")]
pub struct T224 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t225")]
pub struct T225 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t226")]
pub struct T226 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t227")]
pub struct T227 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t228")]
pub struct T228 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t229")]
pub struct T229 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t230")]
pub struct T230 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t231")]
pub struct T231 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t232")]
pub struct T232 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t233")]
pub struct T233 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t234")]
pub struct T234 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t235")]
pub struct T235 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t236")]
pub struct T236 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t237")]
pub struct T237 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t238")]
pub struct T238 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t239")]
pub struct T239 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t240")]
pub struct T240 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t241")]
pub struct T241 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t242")]
pub struct T242 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t243")]
pub struct T243 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t244")]
pub struct T244 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t245")]
pub struct T245 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t246")]
pub struct T246 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t247")]
pub struct T247 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t248")]
pub struct T248 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t249")]
pub struct T249 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t250")]
pub struct T250 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t251")]
pub struct T251 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t252")]
pub struct T252 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t253")]
pub struct T253 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t254")]
pub struct T254 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t255")]
pub struct T255 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t256")]
pub struct T256 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t257")]
pub struct T257 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t258")]
pub struct T258 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t259")]
pub struct T259 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t260")]
pub struct T260 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t261")]
pub struct T261 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t262")]
pub struct T262 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t263")]
pub struct T263 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t264")]
pub struct T264 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t265")]
pub struct T265 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t266")]
pub struct T266 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t267")]
pub struct T267 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t268")]
pub struct T268 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t269")]
pub struct T269 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t270")]
pub struct T270 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t271")]
pub struct T271 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t272")]
pub struct T272 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t273")]
pub struct T273 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t274")]
pub struct T274 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t275")]
pub struct T275 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t276")]
pub struct T276 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t277")]
pub struct T277 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t278")]
pub struct T278 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t279")]
pub struct T279 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t280")]
pub struct T280 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t281")]
pub struct T281 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t282")]
pub struct T282 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t283")]
pub struct T283 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t284")]
pub struct T284 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t285")]
pub struct T285 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t286")]
pub struct T286 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t287")]
pub struct T287 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t288")]
pub struct T288 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t289")]
pub struct T289 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t290")]
pub struct T290 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t291")]
pub struct T291 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t292")]
pub struct T292 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t293")]
pub struct T293 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t294")]
pub struct T294 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t295")]
pub struct T295 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t296")]
pub struct T296 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t297")]
pub struct T297 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t298")]
pub struct T298 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
#[form::form("t299")]
pub struct T299 { #[ask("Name", length = 1..=80)] pub name: String, /** What it is for. */ pub kind: String, #[was("cap")] #[ask("Limit", default = 3, range = 1..=10)] pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, #[ask(example = "x")] pub extra: Option<String> }
pub fn all() -> Vec<&'static form::Shape> { vec![<T0 as form::Form>::SHAPE,<T1 as form::Form>::SHAPE,<T2 as form::Form>::SHAPE,<T3 as form::Form>::SHAPE,<T4 as form::Form>::SHAPE,<T5 as form::Form>::SHAPE,<T6 as form::Form>::SHAPE,<T7 as form::Form>::SHAPE,<T8 as form::Form>::SHAPE,<T9 as form::Form>::SHAPE,<T10 as form::Form>::SHAPE,<T11 as form::Form>::SHAPE,<T12 as form::Form>::SHAPE,<T13 as form::Form>::SHAPE,<T14 as form::Form>::SHAPE,<T15 as form::Form>::SHAPE,<T16 as form::Form>::SHAPE,<T17 as form::Form>::SHAPE,<T18 as form::Form>::SHAPE,<T19 as form::Form>::SHAPE,<T20 as form::Form>::SHAPE,<T21 as form::Form>::SHAPE,<T22 as form::Form>::SHAPE,<T23 as form::Form>::SHAPE,<T24 as form::Form>::SHAPE,<T25 as form::Form>::SHAPE,<T26 as form::Form>::SHAPE,<T27 as form::Form>::SHAPE,<T28 as form::Form>::SHAPE,<T29 as form::Form>::SHAPE,<T30 as form::Form>::SHAPE,<T31 as form::Form>::SHAPE,<T32 as form::Form>::SHAPE,<T33 as form::Form>::SHAPE,<T34 as form::Form>::SHAPE,<T35 as form::Form>::SHAPE,<T36 as form::Form>::SHAPE,<T37 as form::Form>::SHAPE,<T38 as form::Form>::SHAPE,<T39 as form::Form>::SHAPE,<T40 as form::Form>::SHAPE,<T41 as form::Form>::SHAPE,<T42 as form::Form>::SHAPE,<T43 as form::Form>::SHAPE,<T44 as form::Form>::SHAPE,<T45 as form::Form>::SHAPE,<T46 as form::Form>::SHAPE,<T47 as form::Form>::SHAPE,<T48 as form::Form>::SHAPE,<T49 as form::Form>::SHAPE,<T50 as form::Form>::SHAPE,<T51 as form::Form>::SHAPE,<T52 as form::Form>::SHAPE,<T53 as form::Form>::SHAPE,<T54 as form::Form>::SHAPE,<T55 as form::Form>::SHAPE,<T56 as form::Form>::SHAPE,<T57 as form::Form>::SHAPE,<T58 as form::Form>::SHAPE,<T59 as form::Form>::SHAPE,<T60 as form::Form>::SHAPE,<T61 as form::Form>::SHAPE,<T62 as form::Form>::SHAPE,<T63 as form::Form>::SHAPE,<T64 as form::Form>::SHAPE,<T65 as form::Form>::SHAPE,<T66 as form::Form>::SHAPE,<T67 as form::Form>::SHAPE,<T68 as form::Form>::SHAPE,<T69 as form::Form>::SHAPE,<T70 as form::Form>::SHAPE,<T71 as form::Form>::SHAPE,<T72 as form::Form>::SHAPE,<T73 as form::Form>::SHAPE,<T74 as form::Form>::SHAPE,<T75 as form::Form>::SHAPE,<T76 as form::Form>::SHAPE,<T77 as form::Form>::SHAPE,<T78 as form::Form>::SHAPE,<T79 as form::Form>::SHAPE,<T80 as form::Form>::SHAPE,<T81 as form::Form>::SHAPE,<T82 as form::Form>::SHAPE,<T83 as form::Form>::SHAPE,<T84 as form::Form>::SHAPE,<T85 as form::Form>::SHAPE,<T86 as form::Form>::SHAPE,<T87 as form::Form>::SHAPE,<T88 as form::Form>::SHAPE,<T89 as form::Form>::SHAPE,<T90 as form::Form>::SHAPE,<T91 as form::Form>::SHAPE,<T92 as form::Form>::SHAPE,<T93 as form::Form>::SHAPE,<T94 as form::Form>::SHAPE,<T95 as form::Form>::SHAPE,<T96 as form::Form>::SHAPE,<T97 as form::Form>::SHAPE,<T98 as form::Form>::SHAPE,<T99 as form::Form>::SHAPE,<T100 as form::Form>::SHAPE,<T101 as form::Form>::SHAPE,<T102 as form::Form>::SHAPE,<T103 as form::Form>::SHAPE,<T104 as form::Form>::SHAPE,<T105 as form::Form>::SHAPE,<T106 as form::Form>::SHAPE,<T107 as form::Form>::SHAPE,<T108 as form::Form>::SHAPE,<T109 as form::Form>::SHAPE,<T110 as form::Form>::SHAPE,<T111 as form::Form>::SHAPE,<T112 as form::Form>::SHAPE,<T113 as form::Form>::SHAPE,<T114 as form::Form>::SHAPE,<T115 as form::Form>::SHAPE,<T116 as form::Form>::SHAPE,<T117 as form::Form>::SHAPE,<T118 as form::Form>::SHAPE,<T119 as form::Form>::SHAPE,<T120 as form::Form>::SHAPE,<T121 as form::Form>::SHAPE,<T122 as form::Form>::SHAPE,<T123 as form::Form>::SHAPE,<T124 as form::Form>::SHAPE,<T125 as form::Form>::SHAPE,<T126 as form::Form>::SHAPE,<T127 as form::Form>::SHAPE,<T128 as form::Form>::SHAPE,<T129 as form::Form>::SHAPE,<T130 as form::Form>::SHAPE,<T131 as form::Form>::SHAPE,<T132 as form::Form>::SHAPE,<T133 as form::Form>::SHAPE,<T134 as form::Form>::SHAPE,<T135 as form::Form>::SHAPE,<T136 as form::Form>::SHAPE,<T137 as form::Form>::SHAPE,<T138 as form::Form>::SHAPE,<T139 as form::Form>::SHAPE,<T140 as form::Form>::SHAPE,<T141 as form::Form>::SHAPE,<T142 as form::Form>::SHAPE,<T143 as form::Form>::SHAPE,<T144 as form::Form>::SHAPE,<T145 as form::Form>::SHAPE,<T146 as form::Form>::SHAPE,<T147 as form::Form>::SHAPE,<T148 as form::Form>::SHAPE,<T149 as form::Form>::SHAPE,<T150 as form::Form>::SHAPE,<T151 as form::Form>::SHAPE,<T152 as form::Form>::SHAPE,<T153 as form::Form>::SHAPE,<T154 as form::Form>::SHAPE,<T155 as form::Form>::SHAPE,<T156 as form::Form>::SHAPE,<T157 as form::Form>::SHAPE,<T158 as form::Form>::SHAPE,<T159 as form::Form>::SHAPE,<T160 as form::Form>::SHAPE,<T161 as form::Form>::SHAPE,<T162 as form::Form>::SHAPE,<T163 as form::Form>::SHAPE,<T164 as form::Form>::SHAPE,<T165 as form::Form>::SHAPE,<T166 as form::Form>::SHAPE,<T167 as form::Form>::SHAPE,<T168 as form::Form>::SHAPE,<T169 as form::Form>::SHAPE,<T170 as form::Form>::SHAPE,<T171 as form::Form>::SHAPE,<T172 as form::Form>::SHAPE,<T173 as form::Form>::SHAPE,<T174 as form::Form>::SHAPE,<T175 as form::Form>::SHAPE,<T176 as form::Form>::SHAPE,<T177 as form::Form>::SHAPE,<T178 as form::Form>::SHAPE,<T179 as form::Form>::SHAPE,<T180 as form::Form>::SHAPE,<T181 as form::Form>::SHAPE,<T182 as form::Form>::SHAPE,<T183 as form::Form>::SHAPE,<T184 as form::Form>::SHAPE,<T185 as form::Form>::SHAPE,<T186 as form::Form>::SHAPE,<T187 as form::Form>::SHAPE,<T188 as form::Form>::SHAPE,<T189 as form::Form>::SHAPE,<T190 as form::Form>::SHAPE,<T191 as form::Form>::SHAPE,<T192 as form::Form>::SHAPE,<T193 as form::Form>::SHAPE,<T194 as form::Form>::SHAPE,<T195 as form::Form>::SHAPE,<T196 as form::Form>::SHAPE,<T197 as form::Form>::SHAPE,<T198 as form::Form>::SHAPE,<T199 as form::Form>::SHAPE,<T200 as form::Form>::SHAPE,<T201 as form::Form>::SHAPE,<T202 as form::Form>::SHAPE,<T203 as form::Form>::SHAPE,<T204 as form::Form>::SHAPE,<T205 as form::Form>::SHAPE,<T206 as form::Form>::SHAPE,<T207 as form::Form>::SHAPE,<T208 as form::Form>::SHAPE,<T209 as form::Form>::SHAPE,<T210 as form::Form>::SHAPE,<T211 as form::Form>::SHAPE,<T212 as form::Form>::SHAPE,<T213 as form::Form>::SHAPE,<T214 as form::Form>::SHAPE,<T215 as form::Form>::SHAPE,<T216 as form::Form>::SHAPE,<T217 as form::Form>::SHAPE,<T218 as form::Form>::SHAPE,<T219 as form::Form>::SHAPE,<T220 as form::Form>::SHAPE,<T221 as form::Form>::SHAPE,<T222 as form::Form>::SHAPE,<T223 as form::Form>::SHAPE,<T224 as form::Form>::SHAPE,<T225 as form::Form>::SHAPE,<T226 as form::Form>::SHAPE,<T227 as form::Form>::SHAPE,<T228 as form::Form>::SHAPE,<T229 as form::Form>::SHAPE,<T230 as form::Form>::SHAPE,<T231 as form::Form>::SHAPE,<T232 as form::Form>::SHAPE,<T233 as form::Form>::SHAPE,<T234 as form::Form>::SHAPE,<T235 as form::Form>::SHAPE,<T236 as form::Form>::SHAPE,<T237 as form::Form>::SHAPE,<T238 as form::Form>::SHAPE,<T239 as form::Form>::SHAPE,<T240 as form::Form>::SHAPE,<T241 as form::Form>::SHAPE,<T242 as form::Form>::SHAPE,<T243 as form::Form>::SHAPE,<T244 as form::Form>::SHAPE,<T245 as form::Form>::SHAPE,<T246 as form::Form>::SHAPE,<T247 as form::Form>::SHAPE,<T248 as form::Form>::SHAPE,<T249 as form::Form>::SHAPE,<T250 as form::Form>::SHAPE,<T251 as form::Form>::SHAPE,<T252 as form::Form>::SHAPE,<T253 as form::Form>::SHAPE,<T254 as form::Form>::SHAPE,<T255 as form::Form>::SHAPE,<T256 as form::Form>::SHAPE,<T257 as form::Form>::SHAPE,<T258 as form::Form>::SHAPE,<T259 as form::Form>::SHAPE,<T260 as form::Form>::SHAPE,<T261 as form::Form>::SHAPE,<T262 as form::Form>::SHAPE,<T263 as form::Form>::SHAPE,<T264 as form::Form>::SHAPE,<T265 as form::Form>::SHAPE,<T266 as form::Form>::SHAPE,<T267 as form::Form>::SHAPE,<T268 as form::Form>::SHAPE,<T269 as form::Form>::SHAPE,<T270 as form::Form>::SHAPE,<T271 as form::Form>::SHAPE,<T272 as form::Form>::SHAPE,<T273 as form::Form>::SHAPE,<T274 as form::Form>::SHAPE,<T275 as form::Form>::SHAPE,<T276 as form::Form>::SHAPE,<T277 as form::Form>::SHAPE,<T278 as form::Form>::SHAPE,<T279 as form::Form>::SHAPE,<T280 as form::Form>::SHAPE,<T281 as form::Form>::SHAPE,<T282 as form::Form>::SHAPE,<T283 as form::Form>::SHAPE,<T284 as form::Form>::SHAPE,<T285 as form::Form>::SHAPE,<T286 as form::Form>::SHAPE,<T287 as form::Form>::SHAPE,<T288 as form::Form>::SHAPE,<T289 as form::Form>::SHAPE,<T290 as form::Form>::SHAPE,<T291 as form::Form>::SHAPE,<T292 as form::Form>::SHAPE,<T293 as form::Form>::SHAPE,<T294 as form::Form>::SHAPE,<T295 as form::Form>::SHAPE,<T296 as form::Form>::SHAPE,<T297 as form::Form>::SHAPE,<T298 as form::Form>::SHAPE,<T299 as form::Form>::SHAPE] }
pub fn take(i: usize, n: form::Node) -> bool { match i { 0 => <T0 as form::Form>::take(n).is_ok(), 1 => <T1 as form::Form>::take(n).is_ok(), 2 => <T2 as form::Form>::take(n).is_ok(), 3 => <T3 as form::Form>::take(n).is_ok(), 4 => <T4 as form::Form>::take(n).is_ok(), 5 => <T5 as form::Form>::take(n).is_ok(), 6 => <T6 as form::Form>::take(n).is_ok(), 7 => <T7 as form::Form>::take(n).is_ok(), 8 => <T8 as form::Form>::take(n).is_ok(), 9 => <T9 as form::Form>::take(n).is_ok(), 10 => <T10 as form::Form>::take(n).is_ok(), 11 => <T11 as form::Form>::take(n).is_ok(), 12 => <T12 as form::Form>::take(n).is_ok(), 13 => <T13 as form::Form>::take(n).is_ok(), 14 => <T14 as form::Form>::take(n).is_ok(), 15 => <T15 as form::Form>::take(n).is_ok(), 16 => <T16 as form::Form>::take(n).is_ok(), 17 => <T17 as form::Form>::take(n).is_ok(), 18 => <T18 as form::Form>::take(n).is_ok(), 19 => <T19 as form::Form>::take(n).is_ok(), 20 => <T20 as form::Form>::take(n).is_ok(), 21 => <T21 as form::Form>::take(n).is_ok(), 22 => <T22 as form::Form>::take(n).is_ok(), 23 => <T23 as form::Form>::take(n).is_ok(), 24 => <T24 as form::Form>::take(n).is_ok(), 25 => <T25 as form::Form>::take(n).is_ok(), 26 => <T26 as form::Form>::take(n).is_ok(), 27 => <T27 as form::Form>::take(n).is_ok(), 28 => <T28 as form::Form>::take(n).is_ok(), 29 => <T29 as form::Form>::take(n).is_ok(), 30 => <T30 as form::Form>::take(n).is_ok(), 31 => <T31 as form::Form>::take(n).is_ok(), 32 => <T32 as form::Form>::take(n).is_ok(), 33 => <T33 as form::Form>::take(n).is_ok(), 34 => <T34 as form::Form>::take(n).is_ok(), 35 => <T35 as form::Form>::take(n).is_ok(), 36 => <T36 as form::Form>::take(n).is_ok(), 37 => <T37 as form::Form>::take(n).is_ok(), 38 => <T38 as form::Form>::take(n).is_ok(), 39 => <T39 as form::Form>::take(n).is_ok(), 40 => <T40 as form::Form>::take(n).is_ok(), 41 => <T41 as form::Form>::take(n).is_ok(), 42 => <T42 as form::Form>::take(n).is_ok(), 43 => <T43 as form::Form>::take(n).is_ok(), 44 => <T44 as form::Form>::take(n).is_ok(), 45 => <T45 as form::Form>::take(n).is_ok(), 46 => <T46 as form::Form>::take(n).is_ok(), 47 => <T47 as form::Form>::take(n).is_ok(), 48 => <T48 as form::Form>::take(n).is_ok(), 49 => <T49 as form::Form>::take(n).is_ok(), 50 => <T50 as form::Form>::take(n).is_ok(), 51 => <T51 as form::Form>::take(n).is_ok(), 52 => <T52 as form::Form>::take(n).is_ok(), 53 => <T53 as form::Form>::take(n).is_ok(), 54 => <T54 as form::Form>::take(n).is_ok(), 55 => <T55 as form::Form>::take(n).is_ok(), 56 => <T56 as form::Form>::take(n).is_ok(), 57 => <T57 as form::Form>::take(n).is_ok(), 58 => <T58 as form::Form>::take(n).is_ok(), 59 => <T59 as form::Form>::take(n).is_ok(), 60 => <T60 as form::Form>::take(n).is_ok(), 61 => <T61 as form::Form>::take(n).is_ok(), 62 => <T62 as form::Form>::take(n).is_ok(), 63 => <T63 as form::Form>::take(n).is_ok(), 64 => <T64 as form::Form>::take(n).is_ok(), 65 => <T65 as form::Form>::take(n).is_ok(), 66 => <T66 as form::Form>::take(n).is_ok(), 67 => <T67 as form::Form>::take(n).is_ok(), 68 => <T68 as form::Form>::take(n).is_ok(), 69 => <T69 as form::Form>::take(n).is_ok(), 70 => <T70 as form::Form>::take(n).is_ok(), 71 => <T71 as form::Form>::take(n).is_ok(), 72 => <T72 as form::Form>::take(n).is_ok(), 73 => <T73 as form::Form>::take(n).is_ok(), 74 => <T74 as form::Form>::take(n).is_ok(), 75 => <T75 as form::Form>::take(n).is_ok(), 76 => <T76 as form::Form>::take(n).is_ok(), 77 => <T77 as form::Form>::take(n).is_ok(), 78 => <T78 as form::Form>::take(n).is_ok(), 79 => <T79 as form::Form>::take(n).is_ok(), 80 => <T80 as form::Form>::take(n).is_ok(), 81 => <T81 as form::Form>::take(n).is_ok(), 82 => <T82 as form::Form>::take(n).is_ok(), 83 => <T83 as form::Form>::take(n).is_ok(), 84 => <T84 as form::Form>::take(n).is_ok(), 85 => <T85 as form::Form>::take(n).is_ok(), 86 => <T86 as form::Form>::take(n).is_ok(), 87 => <T87 as form::Form>::take(n).is_ok(), 88 => <T88 as form::Form>::take(n).is_ok(), 89 => <T89 as form::Form>::take(n).is_ok(), 90 => <T90 as form::Form>::take(n).is_ok(), 91 => <T91 as form::Form>::take(n).is_ok(), 92 => <T92 as form::Form>::take(n).is_ok(), 93 => <T93 as form::Form>::take(n).is_ok(), 94 => <T94 as form::Form>::take(n).is_ok(), 95 => <T95 as form::Form>::take(n).is_ok(), 96 => <T96 as form::Form>::take(n).is_ok(), 97 => <T97 as form::Form>::take(n).is_ok(), 98 => <T98 as form::Form>::take(n).is_ok(), 99 => <T99 as form::Form>::take(n).is_ok(), 100 => <T100 as form::Form>::take(n).is_ok(), 101 => <T101 as form::Form>::take(n).is_ok(), 102 => <T102 as form::Form>::take(n).is_ok(), 103 => <T103 as form::Form>::take(n).is_ok(), 104 => <T104 as form::Form>::take(n).is_ok(), 105 => <T105 as form::Form>::take(n).is_ok(), 106 => <T106 as form::Form>::take(n).is_ok(), 107 => <T107 as form::Form>::take(n).is_ok(), 108 => <T108 as form::Form>::take(n).is_ok(), 109 => <T109 as form::Form>::take(n).is_ok(), 110 => <T110 as form::Form>::take(n).is_ok(), 111 => <T111 as form::Form>::take(n).is_ok(), 112 => <T112 as form::Form>::take(n).is_ok(), 113 => <T113 as form::Form>::take(n).is_ok(), 114 => <T114 as form::Form>::take(n).is_ok(), 115 => <T115 as form::Form>::take(n).is_ok(), 116 => <T116 as form::Form>::take(n).is_ok(), 117 => <T117 as form::Form>::take(n).is_ok(), 118 => <T118 as form::Form>::take(n).is_ok(), 119 => <T119 as form::Form>::take(n).is_ok(), 120 => <T120 as form::Form>::take(n).is_ok(), 121 => <T121 as form::Form>::take(n).is_ok(), 122 => <T122 as form::Form>::take(n).is_ok(), 123 => <T123 as form::Form>::take(n).is_ok(), 124 => <T124 as form::Form>::take(n).is_ok(), 125 => <T125 as form::Form>::take(n).is_ok(), 126 => <T126 as form::Form>::take(n).is_ok(), 127 => <T127 as form::Form>::take(n).is_ok(), 128 => <T128 as form::Form>::take(n).is_ok(), 129 => <T129 as form::Form>::take(n).is_ok(), 130 => <T130 as form::Form>::take(n).is_ok(), 131 => <T131 as form::Form>::take(n).is_ok(), 132 => <T132 as form::Form>::take(n).is_ok(), 133 => <T133 as form::Form>::take(n).is_ok(), 134 => <T134 as form::Form>::take(n).is_ok(), 135 => <T135 as form::Form>::take(n).is_ok(), 136 => <T136 as form::Form>::take(n).is_ok(), 137 => <T137 as form::Form>::take(n).is_ok(), 138 => <T138 as form::Form>::take(n).is_ok(), 139 => <T139 as form::Form>::take(n).is_ok(), 140 => <T140 as form::Form>::take(n).is_ok(), 141 => <T141 as form::Form>::take(n).is_ok(), 142 => <T142 as form::Form>::take(n).is_ok(), 143 => <T143 as form::Form>::take(n).is_ok(), 144 => <T144 as form::Form>::take(n).is_ok(), 145 => <T145 as form::Form>::take(n).is_ok(), 146 => <T146 as form::Form>::take(n).is_ok(), 147 => <T147 as form::Form>::take(n).is_ok(), 148 => <T148 as form::Form>::take(n).is_ok(), 149 => <T149 as form::Form>::take(n).is_ok(), 150 => <T150 as form::Form>::take(n).is_ok(), 151 => <T151 as form::Form>::take(n).is_ok(), 152 => <T152 as form::Form>::take(n).is_ok(), 153 => <T153 as form::Form>::take(n).is_ok(), 154 => <T154 as form::Form>::take(n).is_ok(), 155 => <T155 as form::Form>::take(n).is_ok(), 156 => <T156 as form::Form>::take(n).is_ok(), 157 => <T157 as form::Form>::take(n).is_ok(), 158 => <T158 as form::Form>::take(n).is_ok(), 159 => <T159 as form::Form>::take(n).is_ok(), 160 => <T160 as form::Form>::take(n).is_ok(), 161 => <T161 as form::Form>::take(n).is_ok(), 162 => <T162 as form::Form>::take(n).is_ok(), 163 => <T163 as form::Form>::take(n).is_ok(), 164 => <T164 as form::Form>::take(n).is_ok(), 165 => <T165 as form::Form>::take(n).is_ok(), 166 => <T166 as form::Form>::take(n).is_ok(), 167 => <T167 as form::Form>::take(n).is_ok(), 168 => <T168 as form::Form>::take(n).is_ok(), 169 => <T169 as form::Form>::take(n).is_ok(), 170 => <T170 as form::Form>::take(n).is_ok(), 171 => <T171 as form::Form>::take(n).is_ok(), 172 => <T172 as form::Form>::take(n).is_ok(), 173 => <T173 as form::Form>::take(n).is_ok(), 174 => <T174 as form::Form>::take(n).is_ok(), 175 => <T175 as form::Form>::take(n).is_ok(), 176 => <T176 as form::Form>::take(n).is_ok(), 177 => <T177 as form::Form>::take(n).is_ok(), 178 => <T178 as form::Form>::take(n).is_ok(), 179 => <T179 as form::Form>::take(n).is_ok(), 180 => <T180 as form::Form>::take(n).is_ok(), 181 => <T181 as form::Form>::take(n).is_ok(), 182 => <T182 as form::Form>::take(n).is_ok(), 183 => <T183 as form::Form>::take(n).is_ok(), 184 => <T184 as form::Form>::take(n).is_ok(), 185 => <T185 as form::Form>::take(n).is_ok(), 186 => <T186 as form::Form>::take(n).is_ok(), 187 => <T187 as form::Form>::take(n).is_ok(), 188 => <T188 as form::Form>::take(n).is_ok(), 189 => <T189 as form::Form>::take(n).is_ok(), 190 => <T190 as form::Form>::take(n).is_ok(), 191 => <T191 as form::Form>::take(n).is_ok(), 192 => <T192 as form::Form>::take(n).is_ok(), 193 => <T193 as form::Form>::take(n).is_ok(), 194 => <T194 as form::Form>::take(n).is_ok(), 195 => <T195 as form::Form>::take(n).is_ok(), 196 => <T196 as form::Form>::take(n).is_ok(), 197 => <T197 as form::Form>::take(n).is_ok(), 198 => <T198 as form::Form>::take(n).is_ok(), 199 => <T199 as form::Form>::take(n).is_ok(), 200 => <T200 as form::Form>::take(n).is_ok(), 201 => <T201 as form::Form>::take(n).is_ok(), 202 => <T202 as form::Form>::take(n).is_ok(), 203 => <T203 as form::Form>::take(n).is_ok(), 204 => <T204 as form::Form>::take(n).is_ok(), 205 => <T205 as form::Form>::take(n).is_ok(), 206 => <T206 as form::Form>::take(n).is_ok(), 207 => <T207 as form::Form>::take(n).is_ok(), 208 => <T208 as form::Form>::take(n).is_ok(), 209 => <T209 as form::Form>::take(n).is_ok(), 210 => <T210 as form::Form>::take(n).is_ok(), 211 => <T211 as form::Form>::take(n).is_ok(), 212 => <T212 as form::Form>::take(n).is_ok(), 213 => <T213 as form::Form>::take(n).is_ok(), 214 => <T214 as form::Form>::take(n).is_ok(), 215 => <T215 as form::Form>::take(n).is_ok(), 216 => <T216 as form::Form>::take(n).is_ok(), 217 => <T217 as form::Form>::take(n).is_ok(), 218 => <T218 as form::Form>::take(n).is_ok(), 219 => <T219 as form::Form>::take(n).is_ok(), 220 => <T220 as form::Form>::take(n).is_ok(), 221 => <T221 as form::Form>::take(n).is_ok(), 222 => <T222 as form::Form>::take(n).is_ok(), 223 => <T223 as form::Form>::take(n).is_ok(), 224 => <T224 as form::Form>::take(n).is_ok(), 225 => <T225 as form::Form>::take(n).is_ok(), 226 => <T226 as form::Form>::take(n).is_ok(), 227 => <T227 as form::Form>::take(n).is_ok(), 228 => <T228 as form::Form>::take(n).is_ok(), 229 => <T229 as form::Form>::take(n).is_ok(), 230 => <T230 as form::Form>::take(n).is_ok(), 231 => <T231 as form::Form>::take(n).is_ok(), 232 => <T232 as form::Form>::take(n).is_ok(), 233 => <T233 as form::Form>::take(n).is_ok(), 234 => <T234 as form::Form>::take(n).is_ok(), 235 => <T235 as form::Form>::take(n).is_ok(), 236 => <T236 as form::Form>::take(n).is_ok(), 237 => <T237 as form::Form>::take(n).is_ok(), 238 => <T238 as form::Form>::take(n).is_ok(), 239 => <T239 as form::Form>::take(n).is_ok(), 240 => <T240 as form::Form>::take(n).is_ok(), 241 => <T241 as form::Form>::take(n).is_ok(), 242 => <T242 as form::Form>::take(n).is_ok(), 243 => <T243 as form::Form>::take(n).is_ok(), 244 => <T244 as form::Form>::take(n).is_ok(), 245 => <T245 as form::Form>::take(n).is_ok(), 246 => <T246 as form::Form>::take(n).is_ok(), 247 => <T247 as form::Form>::take(n).is_ok(), 248 => <T248 as form::Form>::take(n).is_ok(), 249 => <T249 as form::Form>::take(n).is_ok(), 250 => <T250 as form::Form>::take(n).is_ok(), 251 => <T251 as form::Form>::take(n).is_ok(), 252 => <T252 as form::Form>::take(n).is_ok(), 253 => <T253 as form::Form>::take(n).is_ok(), 254 => <T254 as form::Form>::take(n).is_ok(), 255 => <T255 as form::Form>::take(n).is_ok(), 256 => <T256 as form::Form>::take(n).is_ok(), 257 => <T257 as form::Form>::take(n).is_ok(), 258 => <T258 as form::Form>::take(n).is_ok(), 259 => <T259 as form::Form>::take(n).is_ok(), 260 => <T260 as form::Form>::take(n).is_ok(), 261 => <T261 as form::Form>::take(n).is_ok(), 262 => <T262 as form::Form>::take(n).is_ok(), 263 => <T263 as form::Form>::take(n).is_ok(), 264 => <T264 as form::Form>::take(n).is_ok(), 265 => <T265 as form::Form>::take(n).is_ok(), 266 => <T266 as form::Form>::take(n).is_ok(), 267 => <T267 as form::Form>::take(n).is_ok(), 268 => <T268 as form::Form>::take(n).is_ok(), 269 => <T269 as form::Form>::take(n).is_ok(), 270 => <T270 as form::Form>::take(n).is_ok(), 271 => <T271 as form::Form>::take(n).is_ok(), 272 => <T272 as form::Form>::take(n).is_ok(), 273 => <T273 as form::Form>::take(n).is_ok(), 274 => <T274 as form::Form>::take(n).is_ok(), 275 => <T275 as form::Form>::take(n).is_ok(), 276 => <T276 as form::Form>::take(n).is_ok(), 277 => <T277 as form::Form>::take(n).is_ok(), 278 => <T278 as form::Form>::take(n).is_ok(), 279 => <T279 as form::Form>::take(n).is_ok(), 280 => <T280 as form::Form>::take(n).is_ok(), 281 => <T281 as form::Form>::take(n).is_ok(), 282 => <T282 as form::Form>::take(n).is_ok(), 283 => <T283 as form::Form>::take(n).is_ok(), 284 => <T284 as form::Form>::take(n).is_ok(), 285 => <T285 as form::Form>::take(n).is_ok(), 286 => <T286 as form::Form>::take(n).is_ok(), 287 => <T287 as form::Form>::take(n).is_ok(), 288 => <T288 as form::Form>::take(n).is_ok(), 289 => <T289 as form::Form>::take(n).is_ok(), 290 => <T290 as form::Form>::take(n).is_ok(), 291 => <T291 as form::Form>::take(n).is_ok(), 292 => <T292 as form::Form>::take(n).is_ok(), 293 => <T293 as form::Form>::take(n).is_ok(), 294 => <T294 as form::Form>::take(n).is_ok(), 295 => <T295 as form::Form>::take(n).is_ok(), 296 => <T296 as form::Form>::take(n).is_ok(), 297 => <T297 as form::Form>::take(n).is_ok(), 298 => <T298 as form::Form>::take(n).is_ok(), 299 => <T299 as form::Form>::take(n).is_ok(), _ => false } }
fn main() { let i = std::env::args().count(); println!("{}", take(i, form::Node::Null) as usize + all().len()); }