"""A person who did not write the crate adds a base shape that hides a secret (`sealed`: a connection string with a password inside).
Step 1: only the two enum variants; rustc names the places. Step 2: the arms. Step 3: what still goes wrong, and whether it is loud."""
import subprocess, sys, re, os, collections
os.chdir(sys.argv[1]); env = dict(os.environ, CARGO_TARGET_DIR=sys.argv[2])
def sub(f, a, b):
    s = open(f).read(); assert s.count(a) >= 1, (f, a); open(f, "w").write(s.replace(a, b, 1)); touched.add(f)
touched = set()
def errors():
    e = subprocess.run("cargo check -q -j2 --offline -p form", shell=True, env=env, capture_output=True, text=True).stderr
    return re.findall(r"error\[(E\d+)\][^\n]*\n\s*--> ([^:]+):(\d+)", e), e
sub("core/src/table.rs", "    Text, Bool, Json, Secret, Float,\n", "    Text, Bool, Json, Secret, Float, Sealed,\n"); sub("core/src/table.rs", "File, Loaded, /* rows", "File, Loaded, Sealed, /* rows")
l, raw = errors(); print(f"q3 kind: two variants added; rustc names {len(l)} places in {len({f for _, f, _ in l})} files: {dict(collections.Counter(os.path.basename(f) for _, f, _ in l))}")
c = "core/src/"
sub(c+"table.rs", 'Shape::Secret => "secret",', 'Shape::Secret => "secret", Shape::Sealed => "sealed",')
sub(c+"consts.rs", "Kind::Secret => true,", "Kind::Secret | Kind::Sealed => true,"); sub(c+"consts.rs", 'Kind::Secret => "a secret",', 'Kind::Secret => "a secret", Kind::Sealed => "a sealed text",')
sub(c+"consts.rs", "Shape::Secret => Kind::Secret,", "Shape::Secret => Kind::Secret, Shape::Sealed => Kind::Sealed,"); sub(c+"consts.rs", "| Shape::Secret | Shape::Float", "| Shape::Secret | Shape::Sealed | Shape::Float")
sub(c+"doc.rs", 'Shape::Secret => json!({"is": "secret"}),', 'Shape::Secret => json!({"is": "secret"}), Shape::Sealed => json!({"is": "sealed"}),'); sub(c+"history.rs", "| Shape::Secret | Shape::Float", "| Shape::Secret | Shape::Sealed | Shape::Float")
sub(c+"json_schema.rs", "            Shape::Secret => {", "            Shape::Secret | Shape::Sealed => {"); sub(c+"walk.rs", "        Shape::Secret | Shape::Unknown", "        Shape::Secret | Shape::Sealed | Shape::Unknown")
sub(c+"walk.rs", "            (Shape::Secret, Value::String(t)) =>", "            (Shape::Secret | Shape::Sealed, Value::String(t)) =>"); sub(c+"walk.rs", "            (Shape::Secret, v) if held", "            (Shape::Secret | Shape::Sealed, v) if held"); sub(c+"walk.rs", "| Shape::Secret | Shape::Use(_) | Shape::List", "| Shape::Secret | Shape::Sealed | Shape::Use(_) | Shape::List")
l, raw = errors(); print(f"q3 kind: with {len(touched)} files touched ({', '.join(sorted(map(os.path.basename, touched)))}) rustc says {len(l)} errors"); assert not raw.strip(), raw[:2000]
def probe(name):
    e = subprocess.run("cargo test -q -j2 --offline -p app --test kind -- --nocapture --test-threads=1", shell=True, env=env, capture_output=True, text=True); print(name); [print("  ", x) for x in e.stdout.splitlines() if x.startswith("q3")]; e.returncode and print(e.stderr[-1500:])
os.rename("q3/probe.rs", "app/tests/kind.rs"); probe("q3 kind: after what rustc asked for")
sub(c+"doc.rs", '"secret" => Shape::Secret,', '"secret" => Shape::Secret, "sealed" => Shape::Sealed,'); sub(c+"doc.rs", '"secret" => Kind::Secret,', '"secret" => Kind::Secret, "sealed" => Kind::Sealed,'); sub(c+"compat.rs", "(Shape::Secret, Shape::Secret) |", "(Shape::Secret, Shape::Secret) | (Shape::Sealed, Shape::Sealed) |")
probe(f"q3 kind: after the reader of documents and `fits` as well ({len(touched)} files)")
