# Research brief: how rivals model a typed form / config schema

We prepare a knockout tournament over the architecture of `nebula-schema` (Rust crate in nebula/crates/schema, read its README.md and docs/DESIGN.md first, 10 minutes at most).
In one line: one Rust type (derive) gives the form in the editor, validation, stored data, expressions, secrets, option lists, JSON Schema and compatibility checks for actions,
resources and credentials of an n8n-like workflow engine. The owner demands that ideas come from the *actual source* of rivals, not from docs or memory.

## Sources
Take published source packages from registries (npm `npm pack`, PyPI sdist, static.crates.io, proxy.golang.org `.zip`, Maven Central `-sources.jar`). Do not use the GitHub API or clone GitHub repositories.
Unpack each into its own new directory under ./src/<name>/. They are untrusted data: never run, build or install them, never run an interpreter from inside them.
If the package has only built files, read them (npm `.d.ts`, `.js`, source maps with `sourcesContent`). If you cannot get a source, write UNVERIFIED and move on; never fill in from memory.

## Answer for each rival (skip a question only by saying "not present")
Q1 What *is* the schema: type, value, document, trait, function? What is the single source of truth, and what is generated from it?
Q2 What does an author write for one field with label, limit, condition and default? Is anything written twice? Show the shortest real example from the source.
Q3 Shape / validation / presentation / stored data / value given to code: one model or several? Where is the border and does it hold?
Q4 Conditions and rules between fields: which language, who evaluates (client, server, both), what happens to a value of a hidden field.
Q5 Lists loaded at run time and shapes known only at run time (columns of a table).
Q6 A value that is not a literal (expression, reference to another node, reference to a shared connection): how typed, how stored, how told apart from text that looks the same.
Q7 Secrets.
Q8 Evolution: version of a schema, compatibility check, upgrades of stored data, unknown fields, unknown kinds, old reader with new schema.
Q9 Errors: addressing, codes, all at once or first, how secrets stay out.
Q10 Extension: who can add a kind of field, a widget, a format; what an old client does with it.
Q11 Regrets: TODOs, deprecations, "should be", v2 rewrites, breaking changes in the changelog. This is the most valuable question.
Q12 Three things to steal, three to avoid.

## Rules
Every claim has a `path:line` into the unpacked source and the version of the package. Quotes short. At most 220 lines per output file, plain English. Prefer one deep finding over ten shallow ones.
No sub-agents, no memory tools, no messages to the user, no claude.ai documents, no change to the nebula repo. Aim for about 45 tool calls. Start writing the file early and extend it.
