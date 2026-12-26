---
title: Cases
tags: [nebula, architecture, schema, proposal]
status: not adopted
created: 2026-12-26
---

# Cases

> [!IMPORTANT]
> Decision of 2026-12-26: `nebula-schema` is not changed. This folder stays as research.

A form stays an ordinary Rust type. "Show this only if" stops being a property of a field and becomes an arm of an enum that the
server picks from the neighbouring answers. The code of a node gets the arm, and not a set of `Option`s that the check has already proved.

It won the contest by a small margin. The score of the final was a tie; the third judge decided by experiment.

## What an author writes

```rust
#[form(by(op: Op))]
pub enum DateTimeOp {
    #[when(op is Op::Format)]
    Format { input: String, format: String, tz_offset_seconds: Option<i32> },
    #[when(op is Op::Parse)]
    Parse { input: String, format: Option<String> },
    #[when(op is Op::Add)]
    Add { input: String, #[ask(range = 0..)] amount: i64, #[ask(default = Unit::Seconds)] unit: Unit },
    #[when(op is Op::Subtract)]
    Subtract { input: String, #[ask(range = 0..)] amount: i64, #[ask(default = Unit::Seconds)] unit: Unit },
    Diff { from: String, to: String, #[ask(default = Unit::Seconds)] unit: Unit },
}

#[form("core.datetime")]
pub struct DateTimeInput {
    #[ask("Operation")] pub op: Op,
    #[cases] pub args: DateTimeOp,
}
```

A default is written once and arrives in the code as a number. A renamed field gets one mark, `#[was("amount")] count: i64`.
Without it the build stops, because stored nodes would lose the value.

## One type, one responsibility

| Type | Responsible for | Output |
|---|---|---|
| a type with `#[form]` | what the author writes | the table `Shape`, and a Rust value |
| `Shape` | the questions, as a table | the editor document, JSON Schema, the name of the form |
| an enum with `#[when]` | which arm applies | one arm with its own fields, limits and defaults |
| `forms.lock` | what was released | rustc's yes or no to a new release |
| `Draft` | answers and expressions before the check | what is stored |
| `check` | one draft against one form | a checked value, or all mistakes with their addresses |
| `Past` | every form that something was stored under | a draft for today's build, forward or back |
| `Kept` | a value that has no place any more | gives it back later, or names it |
| `Vault` | secrets by their place in the form | the secret for the code only, never for a draft |

A new kind of field touched 24 schema files in [nebula#1299](https://github.com/vanyastaff/nebula/pull/1299). The same experiment in the prototype
touched 7, and no forgotten place was silent.

## How it won

| Design | Qualifying | Round 1 | Round 2 | Final, judges 1 and 2 |
|---|---|---|---|---|
| **Cases**: a condition is an enum arm | 72.3 | 68.0 | 70.5 | 71.5 and 74.3 |
| **Frozen form**: a value names the exact form it was written under | 70.0 | 71.5 | 74.3 | 71.8 and 72.8 |
| **Shapes and words**: six shapes, an open dictionary of rules | 73.8 | 72.8 | 70.0, out | |
| **Worlds**: one type constructor for all states | 65.8 | 61.0, out | | |
| **Dialogue**: a form is a function that asks | 49.5, out | | | |
| today's `nebula-schema` | 55.5 | 55.5 | 55.5 | 55.5 and 55.5 |

The noise is about 3.5 points. Judge 3 tested the two claims on which the others split:

- **Can Cases open a node that a newer build saved?** Yes, with one new file beside the core. Over 44 049 openings nothing changed its meaning in silence; the rival had 8 such cases.
- **Can Frozen form give two arms two limits for one key?** Yes, but through ten files of its core, and two defaults still do not work.

The rival has the stronger proof and names the gaps between two forms better. The table of past forms and `Kept` come from it.

## Against main

Of 48 behaviours of main, 37 are the same, 6 differ and 5 cannot be said yet. After the final four more shipped forms were ported and 35 documents
were run through the prototype and the real crates: 29 same answers; 3 documents that main's form accepts although the node then fails in serde; 1 typo that main accepts;
2 where main is better, because the prototype has no word for "this list must be given".

Missing today: an own message for one use of a rule, an own value beside the options of a select, `emit_as`, transformers, "must be an expression",
named conditions, a notice, serde's internal tag.

## Weak points

- **Nothing was tried on main.** The steps below come from reading.
- **The prototype cannot be moved as it is**: about 9 200 lines of core and 1 700 of macro, and its two main files are hard to read.
- **A secret beside an address.** Without `given_for`, whoever edits a node can send the kept token to another address. A hint says so and stops nothing. For a login enum with the address outside, `given_for` cannot be used yet.
- **A forgotten `forms.lock`**: rustc then sees no lost field.
- **Build time grows with releases**: 300 forms take 1.2–1.7 s, with two released editions each 5–6 s.
- **The past was tested on simple forms**, without a real database and without two builds writing at once.

Before the first pull request: the judge's fix of a panic, `Past` and `Kept`; a check that refuses a draft of another form; a real hash and random ids;
`given_for` that sees neighbouring and outer records; "the list must be given"; the duel as a law test; formatting and smaller files.

## The way from main

| Step | Does | Deletes |
|---|---|---|
| 1 | the new core beside the old one, all fixtures through both | nothing |
| 2 | editor document and JSON Schema from `Shape` | `json_schema.rs`, `form.rs`, `export_budget.rs` |
| 3 | compatibility between nodes | `compat/` |
| 4 | `forms.lock`, the name of the form in a node, the table of past forms | nothing |
| 5 | `#[form]`, `plugin-core` first; **stop and look** | the old derive in that crate |
| 6 | the new check | validation, preparation, `lint/` |
| 7 | the vault | `disclosure.rs` |
| 8 | `#[was]` for upgrades, for every kind of component | most of both `upgrade.rs` |
| 9 | loaders | `source_request.rs` |
| 10 | clean up | `enum Property`, `field.rs`, the old derive |

`Use<C>` stays as authors write it, and the form knows only a key and an id of a component. So steps 1–4 do not wait for the component architecture.

## Open decisions

| Question | Advice |
|---|---|
| Is `""` an answer for a required text or secret? | no, as in main |
| May data of another node stand where expressions are forbidden? | yes, as in main, plus a stricter state "nothing from outside" for a field such as `sql` |
| What about the value of a hidden field? | keep it, do not check it, do not give it to the code |
| Files by link and inline? | keep both |
| Is `forms.lock` mandatory for a plugin? | yes |
| Which missing words return? | the own message and the own value in a select; the first five were searched for, and no shipped node uses any |
