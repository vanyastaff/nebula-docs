# Five entrants

Seventeen candidates (16 generated plus today's contract carried to its end) were grouped by their answer to two questions: *what is the unit?* and *where does a
need live?* Letters carry no meaning. All constraints of FACTS.md apply. Sources: ideas/*.md.

## A — Connection with methods
Unit: a service; one live connection type and `impl` methods on it. Need: the receiver (`&self` / `&mut self`) plus named extra arguments `On<T>`.
Kind: the return type of the method names a protocol (value, `Page`, `Ticket<Job>`, `Question<F>`, `Feed<E, Mark>`, `Hook`, `Live`); the engine owns one driver per protocol.
Stored: a call `{on, verb, version, args}`; a tool is a call with holes. Loops, agents, batches, scopes are blocks in the workflow document.
From: author.md #1, durability.md #2, editor.md B, operations.md #2.

## B — One form, needs at addresses
Unit: one form struct per component and one behaviour. Need: an ordinary typed field at any depth of the form, `Use<Database>` or an ability `Use<dyn SignHttp>`; it cannot
be decoded from data. Kind: the return type of the behaviour. Stored: one record shape `{data, sources}` for nodes, triggers, resources and credentials; a chosen
connection is one more source kind at an address; one set of upgrade steps moves values and needs.
From: author.md #3, editor.md A, operations.md #1.

## C — Rehearsal
Unit: an `async fn` over sealed values `Later<T>`; needs are fields. Kind: what the body gives, and what is observed. The engine runs the same body before the run with
holes instead of values, walks every path and knows every effect, wait and connection in advance; effects are requests as data, journaled before sending.
From: invent-rust.md #15, author.md #2 (requests as data), compare durability.md #1 (named stops).

## D — Owned things
Unit: a component whose fields say what it does to outside things: reads `&At<T>`, changes `&mut At<T>`, takes `Own<T>`, keeps `Held<L>`. A durable book of open things
with an owner; the engine ends what is left after failure, cancel or crash; a borrow check over the whole workflow. Rights can be narrowed per node (`/cents <= 5000`,
twice per run) and counted in the ledger. Kind: what is left behind and who owns it.
From: invent-rust.md #16, invent-foreign.md #1 (warrants).

## E — Thin base, a trait per kind, separate slots
Today's direction carried to its end: `Component { Kind, KEY, Config, metadata() }` for action, resource, credential and trigger; one author trait per kind of node (stateless,
paged, batch, stateful, control, agent, remote job, poll, webhook, stream trigger); needs are declared apart from parameters, as named slots (typed by component or by capability) with
bindings stored beside `parameters` in `slot_bindings`; shared `upgrades()` for all; false kinds removed; triggers get the same input, slots and upgrades.
From: the code of main 0.47.0 (crates/component, crates/action, crates/resource, crates/credential), FACTS.md.

## Not entered, and why (a judge may object)
- Named Stops (durability #1): every `await` becomes a public storage format the author must keep readable; the likely escape (five calls in one operation) hides the crash windows.
- Look Before Act (durability #3): trusts "absent"; one wrong lookup is a double charge that passes every test; an extra read per write.
- Wired Parts (editor C): one GET with a key is 11 stored pieces against 3; one human choice becomes a graph edit.
- Released Documents (operations #3): a second language for types; reverses the owner's `const KEY` decision and "the Rust type is the source".
- Rows and Facets (invent-foreign #2): what a row means is written nowhere; the compiler checks no combination; highest migration cost. Its adjectives (`watch`, `all_pages`,
  `approve` over any operation that returns a page) are a graft that any design may take, with attribution.
