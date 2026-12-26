import sys
n=300
for mode in ("form","serde","locked"):
    f = mode!="serde"
    A=(lambda a: a) if f else (lambda a: "")
    o=["#![allow(dead_code)]"]
    for i in range(n):
        D = f'#[form::form("t{i}")]' if mode=="locked" else "#[form::form]" if f else "#[derive(serde::Deserialize)]"
        o.append(f'''{D}
pub struct T{i} {{ {A('#[ask("Name", length = 1..=80)]')} pub name: String, /** What it is for. */ pub kind: String, {'#[was("cap")] ' if mode=="locked" else ""}{A('#[ask("Limit", default = 3, range = 1..=10)]')} pub limit: u32,
 pub note: Option<String>, pub flag: bool, pub tags: Vec<String>, pub ratio: Option<i64>, {A('#[ask(example = "x")]')} pub extra: Option<String> }}''')
    if f: o.append("pub fn all() -> Vec<&'static form::Shape> { vec!["+",".join(f"<T{i} as form::Form>::SHAPE" for i in range(n))+"] }\npub fn take(i: usize, n: form::Node) -> bool { match i { "+"".join(f"{i} => <T{i} as form::Form>::take(n).is_ok(), " for i in range(n))+"_ => false } }")
    else: o.append("pub fn take(i: usize, n: serde_json::Value) -> bool { match i { "+"".join(f"{i} => serde_json::from_value::<T{i}>(n).is_ok(), " for i in range(n))+"_ => false } }")
    m = "fn main() { let i = std::env::args().count(); println!(\"{}\", take(i, "+("form::Node::Null) as usize + all().len()" if f else "serde_json::Value::Null)")+"); }"
    o.append(m)
    open(f"scale/{mode}/src/main.rs","w").write("\n".join(o))
    dep = 'form = { path = "../../core" }' if f else 'serde = { version = "1", features = ["derive"] }\nserde_json = "1"'
    open(f"scale/{mode}/Cargo.toml","w").write(f'[package]\nname = "scale-{mode}"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\n{dep}\n')
# two released editions of every form: in the first `limit` was `cap`, and `extra` came with the second; today `flag` may be left out as before and `limit` has its mark
rows="/name\ttext\t\trequired\tlength=[1,80]\n/kind\ttext\t\trequired\n/%s\tint\t\t=3\trange=[1,10]\tint=[0,4294967295]\n/note\ttext\t\tnull\n/flag\tbool\t\t=false\n/tags\tlist\t\tempty\n/tags/*\ttext\t\trequired\n/ratio\tint\t\tnull\tint=[-9223372036854775808,9223372036854775807]\n"
ed=lambda i,n: f"[t{i}@{n}]\n/\trecord\tT{i}\trequired\n"+(rows%"cap" if n==1 else rows%"limit"+"/extra\ttext\t\tnull\n")
open("scale/locked/forms.lock","w").write("\n".join(ed(i,k) for i in range(n) for k in (1,2)))
