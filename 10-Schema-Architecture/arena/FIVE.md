# Five entrants
Thirteen architectures were proposed (ideas/*.md). They were grouped by the answer to one question: *what is the schema?* Letters carry no meaning. K1–K10 of FACTS.md bind everybody.

## A — Cases: the schema is the algebraic type itself (ideas/author.md #1)
Records and choices; a choice is *asked* or *computed* from sibling fields (`#[when(model in ..)]`), the last arm takes the rest, so exactly one arm holds and code uses `match`. An attribute macro owns serde and emits a const table. Four presences follow from the Rust type; the server fills defaults. `forms.lock` stops the build when a released key vanishes.

## B — Shapes and words: the schema is a tree of a closed grammar with open vocabulary (ideas/growth.md #1, ideas/author.md #3)
Six shapes (leaf, record, list, dict, union, any); everything else is a *name* over a shape or a *word* with id, data, check, merge law, compatibility law and export, no default methods. One recursion per arity: schema, schema+value, schema+schema. It is also the direction of today's `Property`, carried to its end.

## C — Frozen form and plan: the schema is an immutable document named by its content (ideas/years.md #2; ideas/invent-foreign.md #1 for the sealed edition)
Every stored value names the form it was answered under. One operation `plan(from, to)` gives upgrade, rollback, connection check, changed columns, changed defaults. Labels are a second document for a form id. Types only produce a document and read through a plan.

## D — Worlds: the schema is a type constructor (ideas/invent-rust.md #1)
`RequestIn<W: World>`: value for the code, stored document, addresses, language table, old version are the same struct in other worlds. A forgotten place is a missing struct field. An erased const `KIND` serves all generic walks; typed worlds touch only the edges.

## E — Dialogue: the schema is a function that asks (ideas/invent-rust.md #2)
Rust `if`/`match` are the conditions; answers are opaque, so the engine runs the function over all ways and folds them into the editor's document. Whoever fills in the form (person, model, pins, old document) is one interface.

## Not entered, and why (a judge may object)
- Sheet (author #2): every field name twice against K2. Its typed handles are a free graft.
- Permanent questions (years #1): birth names for ever, and echoes fail when an old build deletes. Its split `absent` (meaning) / `start` (what the editor writes into a new form) is a free graft.
- Ledger / Dated facts (years #3, growth #2): a second committed file that branches fight over; the check "last released form = type, by rustc" is a free graft.
- One judge (growth #3): a mechanism for checks, its law test (check, partial check, compatibility and upgrade must agree on samples) is a free graft.
- Balanced books (invent-foreign #2): a mechanism for walks; "proof only when every entry was accounted for" and exports that list what they could not say are free grafts.
- Today's `Property` unchanged: not an entrant, but judges score main 0.47.0 with the same table as the zero line. A design that does not beat main clearly must not win.
