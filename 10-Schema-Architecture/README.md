---
title: Schema architecture
tags: [nebula, architecture, schema, moc]
status: draft
created: 2026-12-26
---

# Schema architecture

How should `nebula-schema` describe a form: what the author writes, what is checked, what is stored for years? This folder holds
the research, the contest of designs, the prototypes and the winner.

> [!IMPORTANT]
> Decision of 2026-12-26: `nebula-schema` is not changed. This folder stays as research.

> [!NOTE]
> Ideas and prototypes. What is built is in [vanyastaff/nebula](https://github.com/vanyastaff/nebula). Nothing there was changed.

## Read in this order

1. [Cases](Cases.md): **the winner, the proposal to check**. Ten minutes.
2. [`facts-about-nebula.md`](facts-about-nebula.md): the crate before the contest (main `967160a`, 0.47.0), fixed constraints K1–K10, abilities C1–C18, pains P1–P13.
3. [`arena/final/verdict3.md`](arena/final/verdict3.md): why it won, and by how little.
4. [`arena/final/A.md`](arena/final/A.md): the winner in full, written before the table of past forms was added. Where it says "there is no way back", verdict 3 is newer.
5. [`trial.md`](trial.md): the forms, stress scenarios and weights. They were fixed before the first idea.

## For a reviewer

Try to break the proposal. A finding with code that compiles, or that should not and does, is worth more than an opinion.

1. **Is a condition really an enum arm?** Find a form from a real integration (`rivals/` lists many) where the arms get worse than `#[when]` on single fields.
2. **Lose a stored value in silence.** Take `prototypes/A4`, two or three releases of a form, and get a value lost or changed without a `Change` or a `Kept`. Rows, nested groups and secrets are the least tried.
3. **Send a kept secret elsewhere.** `given_for` does not reach from a login enum to an address outside of it. How should it?
4. **Is `forms.lock` bearable** for somebody who writes a plugin once a month? What happens when it is forgotten?
5. **Was the runner-up the better choice?** `prototypes/C3` has the stronger proof. Two of the three judges chose the winner, the margin is inside the noise.
6. **Is the way from main real?** Nobody tried it. Check the ten steps against the code.
7. **Say what you would delete.**

Please answer in this order: a verdict (Cases, Frozen form, or keep today's schema), the finding that decided it with its evidence, then the rest.
Mark what you ran and what you only read.

## What is here

| Path | What |
|---|---|
| [`rivals/`](rivals) | notes on 30 products and libraries, from their published source packages |
| [`ideas/`](ideas) | 13 architectures from five seats |
| [`arena/`](arena) | the contest: rules, qualifying, two rounds, the final; designs, attacks, verdicts |
| [`arena/final/own-check.md`](arena/final/own-check.md) | four shipped forms, 35 documents, the winner against the real crates |
| [`prototypes/A4`](prototypes/A4) | the winner with the table of past forms: 129 tests, 51 wrong programs |
| [`prototypes/C3`](prototypes/C3) | the runner-up, "Frozen form and plan": 87 tests, 32 wrong programs |
| [`prototypes/C3-limits-per-arm.patch`](prototypes/C3-limits-per-arm.patch) | what the third judge changed in it to give two arms two limits (sources only; its recorded vectors must be written anew) |
| [`prototypes/duel`](prototypes/duel) | both over the same random forms and chains of releases |

The texts name prototypes by letter and version. Earlier versions (`A1` to `A3`, `B1`, `B2`, `C1`, `C2`, `D1`) are not here, so
`A4/before/run.sh`, which needs `A2`, does not run. The benchmark crates of `C3` were left out. Paths under `/tmp` and `src/` in the notes were working copies and are not here.
In the notes `nebula/` means the main repository. Quotes from other projects are short, for comparison, and stay under the licence of their project.

## Run

Rust 1.101. The builds are set to offline; run `cargo fetch` once in each folder first.

```sh
cd prototypes/A4 && cargo test --workspace && sh mistakes/run.sh
cd prototypes/C3 && cargo test --workspace      # the random laws take about a minute
cd prototypes/duel && sh run.sh 777 200
```
