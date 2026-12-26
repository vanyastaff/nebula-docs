use nebula_form::{*, serde_json::{self, Value, json}}; use std::io::*;
fn n(t:&Tree)->Value{ match t { Tree::Leaf(v)=>v.clone(), Tree::List(l)=>l.iter().map(n).collect(), Tree::Object(o)=>Value::Object(o.iter().map(|(k,v)|(k.clone(),n(v))).collect()), Tree::Sealed(s)=>json!({"$s":s.reveal()}), Tree::From(s)=>match &s.from { From::Use{id,..}=>json!({"$use":id}), From::Held{id}=>json!({"$held":id}), _=>json!("$wait") } } }
fn codes(r:&Refused)->Value{ json!(r.report.wrong.iter().map(|f|format!("{} {}",f.path,f.code)).collect::<Vec<_>>()) }
fn judge(f:&Form,k:&Kinds,t:Tree)->(Value,Option<Value>,usize){ match check(f,k,t){Err(r)=>(codes(&r),None,0),Ok(v)=>{let w=v.report.waiting.len(); let x=n(v.draft().tree()); match v.ready(){Ok(r)=>(json!([]),Some(n(r.tree())),w),Err(_)=>(json!([]),Some(x),w.max(1))}}} }
fn main(){ let k=demo::kinds(); let out=stdout(); let mut out=out.lock();
 for l in stdin().lock().lines(){ let v:Value=serde_json::from_str(&l.unwrap()).unwrap();
  let r=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{ let mk=|v:&Value|Form::from_json(v).and_then(|f|f.freeze(&k).map_err(|e|format!("{e:?}"))); let (old,new)=match(mk(&v["old"]),mk(&v["new"])){(Ok(a),Ok(b))=>(a,b),(a,b)=>return json!({"bad":[a.err(),b.err()]})};
   let (l0,l1)=(lint(&old,&k),lint(&new,&k)); if !l0.is_empty()||!l1.is_empty(){ return json!({"lint":[format!("{l0:?}"),format!("{l1:?}")]}) }
   let moves:Moves=serde_json::from_value(v["moves"].clone()).unwrap(); let e=|f:&Form,m:Moves|Edition{form:f.clone(),look:Look::new(),moves:m,faults:vec![],words:vec![]};
   let mut shelf=Shelf::default(); shelf.chain(&[e(&old,Moves::default()),e(&new,moves)]); let p=shelf.plan(&k,&old.id(),&new.id()).unwrap(); let f=|p:&Plan|->Vec<String>{p.gaps.iter().map(|g|format!("{:?} {} {}",g.harm,g.at,g.code)).collect()};
   let own=f(&plan(&k,&old,&old,&Moves::default(),Goal::Upgrade)); let mut docs=vec![];
   for d in v["docs"].as_array().unwrap(){ let mut vault=Vault::new(); let src:Vec<Placed>=serde_json::from_value(d["sources"].clone()).unwrap();
    let t=match Tree::read(d["data"].clone(),src){Ok(t)=>t,Err(e)=>{docs.push(json!({"n0":[e],"refused":true,"d0":null}));continue}};
    let (n0,j0,w0)=judge(&old,&k,t.clone()); let (sealed,ready0)=match check(&old,&k,t){Ok(v)=>{let s=v.draft().clone(); let r=match d.get("results"){Some(res)=>{let res=serde_json::from_value(res.clone()).unwrap(); match settle(&old,&k,&v,&res,&|_,_|Err("late".into())){Ok(r)=>json!([[],n(r.tree())]),Err(r)=>json!([codes(&r),null])}},None=>Value::Null}; (s,r)},Err(r)=>(r.draft,Value::Null)};
    let st=match sealed.stow(vec![],&mut vault){Ok(s)=>s,Err(e)=>{docs.push(json!({"n0":n0,"d0":j0,"stow":e}));continue}}; let leak=st.to_json().to_string().contains("SEC-"); let stored=st.to_json();
    let (up,n1,d1,st1)=match upgrade(&shelf,&k,&st,&new.id(),&mut vault){Err(e)=>(json!(e),Value::Null,None,Value::Null),Ok(m)=>{let s1=m.stored.to_json(); match open(&m.stored,&new,&k,&vault){Ok(t)=>{let (a,b,_)=judge(&new,&k,t); (Value::Null,a,b,s1)},Err(e)=>(Value::Null,json!(["OPEN",e]),None,s1)}}};
    docs.push(json!({"n0":n0,"d0":j0,"w0":w0,"leak":leak,"r0":ready0,"up":up,"n1":n1,"d1":d1,"stored":stored,"stored1":st1})); }
   json!({"gaps":f(&p),"own":own,"docs":docs}) }));
  writeln!(out,"{}",r.unwrap_or(json!({"panic":true}))).unwrap(); } }
