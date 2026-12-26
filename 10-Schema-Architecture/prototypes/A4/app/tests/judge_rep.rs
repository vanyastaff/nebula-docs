#![allow(dead_code)]
use form::*; use serde_json::{Value,json}; use std::{sync::Arc,time::Instant};
fn codes<T>(r:&Report<T>)->Vec<String>{r.notes.iter().filter(|n|n.error).take(3).map(|n|format!("{} {}",n.at.chars().take(40).collect::<String>(),n.code)).collect()}
#[form("host")] #[derive(Debug)] pub struct Host{ pub name:String, pub rows:Vec<Row>, pub any:Option<Value> }
#[form] #[derive(Debug)] pub struct Row{ pub a:String }
fn deep(n:usize)->Value{ let mut v=json!(1); for _ in 0..n { v=Value::Array(vec![v]) } v }
#[test] fn depth(){ for n in [60,120,1000] { let r=check::<Host>(Draft::new(json!({"name":"n","rows":[],"any":deep(n)}))); println!("A depth {n} stored: {:?}",codes(&r));
  let r=check::<Host>(Draft::new(json!({"name":"n","rows":[],"any":null})).expression("/any","$x")).valid.unwrap().fill(&[("/any".to_owned(),deep(n))].into()); println!("A depth {n} result: {:?} {}",codes(&r),r.valid.is_some()); }
 println!("A text 10000 deep: {:?}", read_json(&("[".repeat(10000)+&"]".repeat(10000))).map(|_|()).map_err(|e|e.chars().take(80).collect::<String>())); }
#[test] fn size(){ for n in [5_000usize,50_000,1_000_000] { let rows:Vec<Value>=(0..n).map(|_|json!({"a":1})).collect(); let t=Instant::now(); let r=check::<Host>(Draft::new(json!({"name":"n","rows":rows}))); println!("A {n} wrong rows: {} notes {:?} {:?}",r.notes.len(),codes(&r).first(),t.elapsed()); }
 let t=Instant::now(); let mut d=Draft::new(json!({"name":"n","rows":(0..15000).map(|_|json!({"a":null})).collect::<Vec<_>>()})); for i in 0..15000 { d=d.expression(&format!("/rows/{i}/a"),"$x") } let r=check::<Host>(d); println!("A 15000 expressions: {:?} {:?}",codes(&r),t.elapsed());
 let t=Instant::now(); let mut d=Draft::new(json!({"name":"n","rows":[],"any":(0..15000).map(|_|Value::Null).collect::<Vec<_>>()})); for i in 0..15000 { d=d.expression(&format!("/any/{i}"),"$x") } let r=check::<Host>(d); println!("A 15000 expressions in open data: {:?} {:?}",codes(&r),t.elapsed());
 let t=Instant::now(); let mut d=Draft::new(json!({"name":"n","rows":[]})); for i in 0..100000 { d=d.expression(&format!("/nope/{i}"),"$x") } let r=check::<Host>(d); println!("A 100000 sources without a place: {} notes {:?}",r.notes.len(),t.elapsed());
 let t=Instant::now(); let r=check::<Host>(Draft::new(json!({"name":"x".repeat(50_000_000),"rows":[]}))); println!("A a text of 50 MB: {:?} {:?}",codes(&r),t.elapsed()); }
// two plugins, two crates, one id
fn t1(_:&Lit,n:&Node)->Option<bool>{ matches!(n,Node::Text(s) if s.len()==4).into() } fn t2(_:&Lit,n:&Node)->Option<bool>{ matches!(n,Node::Text(s) if s.len()==2).into() }
static W1:Word=Word::limit("bank.code@1",&[Kind::Text],Laws{test:t1,implies:|a,b|a==b,schema:|_,_|None,args:|_|true}); static W2:Word=Word::limit("bank.code@1",&[Kind::Text],Laws{test:t2,implies:|a,b|a==b,schema:|_,_|None,args:|_|true});
static BOTH:&[&Word]=&[&W1,&W2]; static BACK:&[&Word]=&[&W2,&W1];
#[test] fn two_plugins(){ let d=json!({"form_version":3,"root":{"is":"record","name":"P","items":[{"ask":"code","type":{"is":"text"},"absent":"refused","limits":{"bank.code@1":null}},{"ask":"n","type":{"is":"int","bounds":["0","99"]},"absent":"refused","limits":{"range":[0,5]}}]}});
 for (n,w) in [("1 then 2",BOTH),("2 then 1",BACK)] { match parse(&d,&Known{words:w,kinds:&[]}) { Err(e)=>println!("A {n}: refused {e}"), Ok(s)=>{ let l=lint(&s); let s=Arc::new(s); let g=|c:&str,x:i32|codes(&check_shape(Ref::Own(s.clone()),Draft::new(json!({"code":c,"n":x})))); println!("A {n}: lint {l:?} abcd {:?} ab {:?} n=50 {:?}",g("abcd",1),g("ab",1),g("abcd",50)) } } }
 let s=parse(&d,&Known{words:&[],kinds:&[]}).unwrap(); println!("A not installed: lint {:?} {:?}",lint(&s),codes(&check_shape(Ref::Own(Arc::new(s)),Draft::new(json!({"code":"abcd","n":1}))))); }
// P4
#[form(by(kind:String))] #[derive(Debug)] pub enum Pick{ #[when(kind=="a")] One{ hint:Option<String> }, #[when(kind=="b")] Two{ hint2:Option<String>, set:Sub }, Rest{ x:Option<String> } }
#[form] #[derive(Debug)] pub struct Sub{ pub u:Option<String>, pub n:Option<u32> }
#[form("p4")] #[derive(Debug)] pub struct P4{ pub kind:String, #[cases] pub pick:Pick }
#[test] fn p4(){ for d in [json!({"kind":"a"}),json!({"kind":"b"}),json!({"kind":"c"}),json!({"kind":"b","hint":"stale","x":"s"})] { let r=check::<P4>(Draft::new(d.clone())); println!("A p4 {d}: {:?} aside {:?} {:?}",codes(&r),r.aside,r.valid.map(|v|v.ready().unwrap().take())); }
 let r=check::<P4>(Draft::new(json!({"kind":null,"hint":"h"})).expression("/kind","$x")); println!("A p4 computed {:?}",codes(&r)); if let Some(v)=r.valid { for k in ["a","b","z"] { let r=check::<P4>(Draft::new(json!({"kind":null,"hint":"h"})).expression("/kind","$x")).valid.unwrap().fill(&[("/kind".to_owned(),json!(k))].into()); println!("   -> {k} {:?} {:?}",codes(&r),r.valid.map(|v|v.ready().unwrap().take())); } drop(v) } }
#[test] fn left_out(){ #[form("lo")] #[derive(Debug)] struct Lo{ kind:String, set:Sub, rows:Vec<Sub> } let r=check::<Lo>(Draft::new(json!({"kind":"b"}))); println!("A a record of options left out: {:?} {:?}",codes(&r),r.valid.map(|v|v.ready().unwrap().take())); println!("A {}",describe(Lo::SHAPE)["root"]["items"][1]); }
#[form("alo",at_least_one(a,b))] pub struct Alo{ pub on:bool, pub a:Option<String>, #[when(on)] pub b:Option<String> }
#[form("uq")] pub struct Uq{ #[ask(unique_by(name))] pub rows:Vec<URow> } #[form] pub struct URow{ pub on:bool, #[when(on)] pub name:Option<String> }
#[test] fn rules_and_arms(){ println!("A lint {:?} {:?}",lint(Alo::SHAPE),lint(Uq::SHAPE)); println!("A at_least_one, only the conditional one is given: {:?}",codes(&check::<Alo>(Draft::new(json!({"on":true,"b":"x"})))));
 println!("A at_least_one, none: {:?}",codes(&check::<Alo>(Draft::new(json!({"on":true}))))); println!("A unique_by, two equal conditional names: {:?}",codes(&check::<Uq>(Draft::new(json!({"rows":[{"on":true,"name":"x"},{"on":true,"name":"x"}]}))))); }
#[form] pub enum Login{ Token{value:Secret}, Basic{user:String,value:Secret} } #[form("lg")] pub struct Lg{ pub login:Login }
#[test] fn arms(){ let mut v=Vault::default(); let r=check::<Lg>(Draft::new(json!({"login":{"mode":"token","value":{"value":"K-TOKEN"}}}))); v.keep(r.secrets); let h=r.draft.data["login"]["value"]["value"].clone(); let mut e=Env::new(); e.vault=&v;
 let r=check_with::<Lg>(Draft::new(json!({"login":{"mode":"basic","value":{"user":"u","value":h}}})),&e); println!("A static other arm: {:?}",codes(&r));
 let r=check_with::<Lg>(Draft::new(json!({"login":{"mode":null,"value":{"user":"u","value":h}}})).expression("/login/mode","$x"),&e); println!("A computed arm: {:?}",codes(&r)); if let Some(x)=r.valid { let r=x.fill_with(&[("/login/mode".to_owned(),json!("basic"))].into(),&e); println!("   run {:?} {:?}",codes(&r),r.valid.map(|v|match v.ready().unwrap().take().unwrap().login{Login::Basic{value,..}=>value.reveal().to_owned(),_=>"token".into()})); } }
#[test] fn words(){ #[form("wd")] pub struct Wd{ #[ask("Limit {1} {all}",range=1..=5)] pub n:u32 } let r=check::<Wd>(Draft::new(json!({"n":9,"nn {0}":1}))); for t in [Talk::english(),Talk::russian(Default::default())] { let mut t=t; if t.labels.is_empty(){t.labels=labels(Wd::SHAPE)} for n in &r.notes { println!("A say {}",t.say(n)); } } }
