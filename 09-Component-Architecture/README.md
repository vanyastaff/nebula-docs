---
title: Component architecture
tags: [nebula, architecture, component, moc]
status: draft
created: 2026-12-25
---

# Component architecture

How should an author write a node, a trigger, a connection or a login for Nebula? This folder holds the research, the
contest of designs, the prototypes and the proposal that is now under review.

> [!NOTE]
> Ideas and prototypes. What is built is in [vanyastaff/nebula](https://github.com/vanyastaff/nebula).

## Read in this order

1. [Roles over one form](<Roles over one form.md>): **the proposal to check**. Ten minutes.
2. [`facts-about-nebula.md`](facts-about-nebula.md): the code before the contest (main `1b7ee9e`), its fixed constraints and its pains.
3. [`arena/final/B.md`](arena/final/B.md): the winner, "One form with needs", in full.
4. [`trial.md`](trial.md): the node kinds and stress scenarios that every design was measured by. It was fixed before the first idea.

## For a reviewer

Try to break the proposal. A finding with code that compiles, or that should not and does, is worth more than an opinion.

1. **Is a role worth a trait?** Find a mistake that roles catch and the winner's `type Gives` does not, or show that every one is caught by both.
2. **Break the rights.** Write a `Choice`, a `Poll` or a `Webhook::accept` in `prototypes/roles` that changes something outside, without `unsafe`. In the toy `Use<A>` has a public field, so go through `Cx`, or say how the field should be closed.
3. **Find a node that fits no role**, or needs two. Take it from a real integration (`rivals/` lists many) and name the file.
4. **Check the four roles that nobody tried**: `Loop`, `Question`, `Listener`, `Login`. Write one of them on the prototype.
5. **Weigh the five objections** at the end of the proposal. Which one would make you keep a single trait? Which one would make you keep today's traits?
6. **Say what you would delete.**

Please answer in this order: a verdict (roles, one trait, or today's traits), the finding that decided it with its evidence, then the rest.
Mark what you ran and what you only read.

## What is here

| Path | What |
|---|---|
| [`rivals/`](rivals) | notes on 19 engines and families of engines, from their source code at pinned commits: n8n, Node-RED, Pipedream, Windmill, Activepieces, Temporal, Restate, Inngest, Trigger.dev, Kestra, Airflow, Dagster, Prefect, Camel, Vector, Redpanda Connect, OpenTelemetry Collector, Terraform, Rust engines |
| [`ideas/`](ideas) | the ideas from six viewpoints |
| [`arena/`](arena) | the contest: qualifying, two rounds, the final; designs, attacks, verdicts |
| [`prototypes/roles`](prototypes/roles) | the proposal: 5 tests, 12 wrong programs |
| [`prototypes/H`](prototypes/H) | the winner with the `#[component]` attribute: 133 tests |
| [`prototypes/A4`](prototypes/A4), [`E2`](prototypes/E2), [`C`](prototypes/C) | the last state of the designs that lost; E2 is the one with a trait for each kind |

The texts of the contest name prototypes by letter and version. Earlier versions (`A`, `A2`, `A3`, `B` to `B4`, `E`, `G`) are not here;
`H` continues `B4`. In the notes a path such as `rival-sources/n8n` means a clone of that repository, and `nebula:` or `nebula/` the main repository.
Quotes from other projects are short, for comparison, and stay under the licence of their project.

## Run

Rust 1.101, no network and no dependencies outside the folder.

```sh
cd prototypes/roles && cargo test && ./mistakes/run.sh
cd prototypes/H && cargo test --workspace
```
