use form::*; use serde_json::{Value, json}; use std::{io::*, sync::Arc, collections::BTreeMap};
fn n(x:&Node)->Value{ match x { Node::Null=>Value::Null, Node::Keep=>json!("$keep"), Node::Clear=>json!("$clear"), Node::Set(x)=>json!({"$set":n(x)}), Node::Wait=>json!("$wait"), Node::Bool(b)=>json!(b), Node::Int(i)=>json!(*i as i64), Node::Float(f)=>json!(f), Node::Text(s)=>json!(s),
 Node::Json{value,..}=>value.clone(), Node::Secret(s)=>json!({"$s":s.reveal()}), Node::Use{id}=>json!({"$use":id}), Node::List(l)=>l.iter().map(n).collect(), Node::Map(m)=>Value::Object(m.iter().map(|(k,v)|(k.clone(),n(v))).collect()),
 Node::Record(f)=>f0(f), Node::Choice{arm,fields}=>{let v=f0(fields); if v==json!({}) {json!(&**arm)} else {json!({"mode":&**arm,"value":v})}}, Node::Ranked{of,..}=>n(of), Node::File(_)=>json!("$file"), Node::Loaded{of,..}=>json!(of) } }
fn f0(f:&Fields)->Value{ let mut o=serde_json::Map::new(); for (k,v) in keys(f) { if k.ends_with('?') { if let Node::Choice{fields,..}=v { if let Value::Object(m)=f0(fields){o.extend(m)} } } else { o.insert(k.clone(), n(v)); } } o.into() }
fn keys(f:&Fields)->Vec<(String,&Node)>{ f.all().map(|(k,v)|(k.clone(),v)).collect() }
fn codes(r:&Report<()>)->Value{ r.notes.iter().filter(|n|n.error).map(|n|json!(format!("{} {}",n.at,n.code))).collect() }
fn main(){ let k=Known{words:acme::WORDS,kinds:acme::KINDS}; let out=stdout(); let mut out=out.lock();
 for l in stdin().lock().lines(){ let l=l.unwrap(); let v:Value=serde_json::from_str(&l).unwrap();
  let r=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{ let (old,new)=(parse(&v["old"],&k),parse(&v["new"],&k)); let (old,new)=match(old,new){(Ok(a),Ok(b))=>(a,b),(a,b)=>return json!({"bad":[a.err(),b.err()]})};
   let l0=lint(&old); let l1=lint(&new); if !l0.is_empty()||!l1.is_empty(){ return json!({"lint":[l0,l1]}) }
   let rel=release(1,&old); let gaps:Vec<String>=covers_now("f@1",&rel,&new).err().into_iter().collect(); let fit:Vec<String>=fits(Aim::Stored,&old,&new).iter().map(|g|format!("{g:?}")).collect();
   let own:Vec<String>=covers_now("f@1",&rel,&old).err().into_iter().chain(fits(Aim::Stored,&old,&old).iter().map(|g|format!("{g:?}"))).collect();
   let (old,new)=(Ref::Own(Arc::new(old)),Ref::Own(Arc::new(new))); let mut docs=vec![];
   for d in v["docs"].as_array().unwrap(){ let dr=Draft{release:1,form:Some(rel.id.to_string()),data:d["data"].clone(),sources:serde_json::from_value(d["sources"].clone()).unwrap(),seen:Default::default()};
     let env=Env::new(); let r0=check_shape_with(old.clone(),dr,&env); let mut vault=Vault::default(); let (n0,d0)=(codes(&r0),r0.valid.as_ref().map(|v|n(v.node()))); let waits=r0.valid.as_ref().map(|v|v.waits().len());
     vault.keep(r0.secrets); let stored=r0.draft; let leak=serde_json::to_string(&stored).unwrap().contains("SEC-");
     let res:BTreeMap<String,Value>=d.get("results").and_then(|r|serde_json::from_value(r.clone()).ok()).unwrap_or_default();
     let ready0= if res.is_empty(){Value::Null}else{ match r0.valid{Some(v)=>{let r=v.fill(&res); json!([codes(&r),r.valid.as_ref().map(|v|n(v.node()))])},None=>Value::Null}};
     let (up,n1,d1,stored1,ch)=match upgrade_from(&[rel.clone()],&new,stored.clone()){ Err(e)=>(json!(e),Value::Null,None,Value::Null,Value::Null), Ok((d,ch))=>{ vault.moved(&ch); let mut env=Env::new(); env.vault=&vault; let s1=serde_json::to_value(&d).unwrap(); let r1=check_shape_with(new.clone(),d,&env); (Value::Null,codes(&r1),r1.valid.as_ref().map(|v|n(v.node())),s1,json!(ch.iter().map(|c|format!("{c:?}")).collect::<Vec<_>>())) } };
     docs.push(json!({"n0":n0,"d0":d0,"w0":waits,"leak":leak,"r0":ready0,"up":up,"n1":n1,"d1":d1,"stored":serde_json::to_value(&stored).unwrap(),"stored1":stored1,"ch":ch})); }
   json!({"gaps":gaps,"fit":fit,"own":own,"docs":docs}) }));
  writeln!(out,"{}",r.unwrap_or(json!({"panic":true}))).unwrap(); } }
