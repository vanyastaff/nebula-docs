#![allow(dead_code)]
use form::*; use serde_json::{Value,json}; use std::{sync::Arc,collections::BTreeMap};
#[form] pub struct Node1 { pub day: Date, pub kids: Vec<Node1> }
#[form("outer")] pub struct Outer { pub tree: Option<Node1>, pub name: String }
#[form("outer2")] pub struct Outer2 { pub tree: Node1, pub name: String }
#[form("outer3")] pub struct Outer3 { pub trees: Vec<Node1>, pub name: String }
#[test] fn a_tree_inside_a_form_fits_itself(){ for s in [Outer::SHAPE,Outer2::SHAPE,Outer3::SHAPE,Node1::SHAPE]{ println!("{:?}\n  {:?}\n  lint {:?}\n round trip {:?}", covers_now("o@1",&release(1,s),s), fits(Aim::Stored,s,s), lint(s), {let p=parse(&describe(s),&Known::default()).unwrap(); (covers_now("o@1",&release(1,&p),&p), release(1,&p).id==release(1,s).id)}); } }
fn codes<T>(r:&Report<T>)->Vec<String>{r.notes.iter().filter(|n|n.error).map(|n|format!("{} {}",n.at,n.code)).collect()}
#[form("hook")] pub struct Hooks{ pub rows:Vec<Hook>, pub env:BTreeMap<String,Secret>, pub r:Keyed, pub auth:Option<app::forms::t3::Auth>, pub tree:Option<Tr> }
#[form] pub struct Hook{ pub url:String, pub token:Secret }
#[form] pub struct Keyed{ pub mode:String, pub value:Option<Secret>, pub signing:Option<Secret> }
#[form] pub struct Tr{ pub token:Option<Secret>, pub kids:Vec<Tr> }
fn saved()->(Value,Vault){ let mut v=Vault::default(); let r=check::<Hooks>(Draft::new(json!({"rows":[{"url":"https://a","token":"K-A"},{"url":"https://b","token":"K-B"}],"env":{"a.com":"K-ENV"},"r":{"mode":"plain","value":"K-VAL","signing":"K-SIGN"},"tree":{"token":"K-T0","kids":[{"token":"K-T1"}]}}))); assert!(r.valid.is_some(),"{:?}",r.notes); let d=r.draft.data; v.keep(r.secrets); (d,v) }
fn go(n:&str,d:Value,v:&Vault){ let mut e=Env::new(); e.vault=v; let r=check_with::<Hooks>(Draft::new(d),&e); let c=codes(&r); println!("{n}: {}", match r.valid { Some(x)=>{let h=x.ready().unwrap().take().unwrap(); format!("RIGHT rows={:?} env={:?} r=({},{:?},{:?})",h.rows.iter().map(|r|(r.url.clone(),r.token.reveal().to_owned())).collect::<Vec<_>>(),h.env.iter().map(|(k,s)|(k.clone(),s.reveal().to_owned())).collect::<Vec<_>>(),h.r.mode,h.r.value.map(|s|s.reveal().to_owned()),h.r.signing.map(|s|s.reveal().to_owned()))},None=>format!("refused {c:?}")}); }
#[test] fn secrets(){ let (d,v)=saved(); println!("{d}"); go("as it is",d.clone(),&v);
 let mut x=d.clone(); x["rows"][0]["url"]=json!("https://evil"); go("another url beside the held token",x,&v);
 let mut x=d.clone(); let a=x["rows"][0]["token"].clone(); x["rows"][0]["token"]=x["rows"][1]["token"].clone(); x["rows"][1]["token"]=a; go("tokens of two rows swapped",x,&v);
 let mut x=d.clone(); let a=x["env"]["a.com"].clone(); x["env"]=json!({"evil.com":a}); go("another key of the dictionary",x,&v);
 let mut x=d.clone(); x["r"]["mode"]=json!("other"); go("a plain field called mode is edited",x,&v);
 let mut x=d.clone(); let s=x["r"]["signing"].clone(); x["r"]=json!({"mode":"signing","value":s}); go("the id of /r/signing at /r/value, with mode=signing",x,&v);
 let mut x=d.clone(); let s=x["tree"]["kids"][0]["token"].clone(); x["tree"]=json!({"token":s}); go("token of a child given to its parent",x,&v);
 // results of a run
 let id=d["env"]["a.com"].clone(); let _=id; let mut x=d.clone(); x["auth"]=Value::Null; let bearer=check::<Hooks>(Draft::new({let mut y=d.clone(); y["auth"]=json!({"mode":"bearer","value":{"token":"K-BEARER"}}); y})); let (hd,hs)=(bearer.draft.data.clone(),bearer.secrets); let mut v2=v.clone(); v2.keep(hs);
 let mut e=Env::new(); e.vault=&v2; let r=check_with::<Hooks>(Draft::new(x).expression("/auth","$webhook.body"),&e); println!("computed auth: {:?}",codes(&r)); if let Some(val)=r.valid{ let r=val.fill_with(&[("/auth".to_owned(),hd["auth"].clone())].into(),&e); println!("  a webhook answers with a held marker: {:?} {}",codes(&r), r.valid.map_or("refused".into(),|x|format!("{:?}",x.ready().unwrap().take().unwrap().auth.map(|a|match a{app::forms::t3::Auth::Bearer{token}=>token.reveal().to_owned(),_=>"?".into()})))); }
}
// the law of the document and a person's tree
#[test] fn a_person_edits_a_form_with_a_tree(){ let k=Known::default(); let d1=describe(Outer::SHAPE); let f1=parse(&d1,&k).unwrap(); let mut d2=d1.clone(); d2["root"]["items"].as_array_mut().unwrap().push(json!({"ask":"note","type":{"is":"text"},"absent":"null"})); let f2=parse(&d2,&k).unwrap(); println!("lint {:?}",lint(&f2)); println!("covers {:?}",covers_now("o@1",&release(1,&f1),&f2));
 let doc=json!({"name":"n","tree":{"day":"2026-01-01","kids":[{"day":"2026-01-02"}]}}); let a=check_shape(Ref::Own(Arc::new(f1)),Draft::new(doc.clone())); println!("valid before {}",a.valid.is_some()); let f1=parse(&d1,&k).unwrap(); let up=upgrade_from(&[release(1,&f1)],&Ref::Own(Arc::new(f2)),Draft{form:Some(release(1,&f1).id.to_string()),..Draft::new(doc)}); println!("{up:?}"); }
#[form("lim",ordered(min, max))] pub struct Lim{ pub min:u32, pub on:bool, #[when(on)] pub max:Option<u32> }
#[test] fn a_rule_over_a_field_with_a_condition(){ println!("lint {:?}",lint(Lim::SHAPE)); let r=check::<Lim>(Draft::new(json!({"min":50,"on":true,"max":3}))); println!("min 50 max 3: {:?} valid {}",codes(&r),r.valid.is_some()); println!("{}",describe(Lim::SHAPE)); }
mod w { use form::*; #[form(name="W",ordered(min,max))] pub struct W1{ pub min:u32, pub max:u32 } #[form(name="W",ordered(low,max))] pub struct W2{ #[was("min")] pub low:u32, pub max:u32 }
 #[form(name="S")] pub struct S1{ pub key:String } #[form(name="S")] pub struct S2{ pub key:Secret } 
 #[form(name="G")] pub struct G1{ pub a:String, pub b:String } #[form(name="G")] pub struct G3{ #[was("b")] pub a:String, #[was("a")] pub c:String } }
#[test] fn marks(){ println!("rename under ordered: {:?}",covers_now("w@1",&release(1,w::W1::SHAPE),w::W2::SHAPE)); println!("text to secret: {:?} fits {:?}",covers_now("s@1",&release(1,w::S1::SHAPE),w::S2::SHAPE),fits(Aim::Stored,w::S1::SHAPE,w::S2::SHAPE)); 
 let (d,c)=upgrade_from(&[release(1,w::S1::SHAPE)],&Ref::Const(w::S2::SHAPE),Draft::new(json!({"key":null})).expression("/key","$x")).unwrap(); println!("  computed: {c:?} {:?}",codes(&check::<w::S2>(d)));
 // two majors at once: 1->2 b is b2; 2->3 a is c, b2 is a. The one type of today has to say both
 let g2=parse(&json!({"form_version":3,"root":{"is":"record","name":"G","items":[{"ask":"b2","type":{"is":"text"}},{"ask":"a","type":{"is":"text"}}]}}),&Known::default()).unwrap(); let (r1,r2)=(release(1,w::G1::SHAPE),release(2,&g2)); println!("covers 1 {:?}\ncovers 2 {:?}",covers_now("g@1",&r1,w::G3::SHAPE),covers_now("g@2",&r2,w::G3::SHAPE)); 
 let d3=json!({"form_version":3,"root":{"is":"record","name":"G","items":[{"ask":"a","type":{"is":"text"},"was":[{"at":"b2"},{"at":"b"}]},{"ask":"c","type":{"is":"text"},"was":[{"at":"a"}]}]}}); let g3=parse(&d3,&Known::default()).unwrap(); println!("both marks: covers 1 {:?} covers 2 {:?}",covers_now("g@1",&r1,&g3),covers_now("g@2",&r2,&g3)); println!("  1->3 {:?}",upgrade_from(&[r1.clone(),r2.clone()],&Ref::Own(Arc::new(g3)),Draft{form:Some(r1.id.to_string()),..Draft::new(json!({"a":"was-a","b":"was-b"}))}).map(|x|(x.0.data.to_string(),x.1)));
 // an old build meets the draft of the new one
 let new=Draft{form:Some(release(2,&g2).id.to_string()),..Draft::at(2,json!({"b2":"x","a":"y"}))}; println!("old build: {:?}",upgrade_from(&[],&Ref::Const(w::G1::SHAPE),new).map(|_|())); }
