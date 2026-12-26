---
title: Roles over one form
tags: [nebula, architecture, component, proposal]
status: draft
created: 2026-12-25
---

# Roles over one form

> [!NOTE]
> A proposal under review, not a description of the code. It mixes two designs: the action traits that `nebula` has
> today and the tournament winner, "One form with needs" ([`arena/final/B.md`](arena/final/B.md)).
> Code facts are from [`nebula` main `967160a`](https://github.com/vanyastaff/nebula/tree/967160a53dc39d76d78afffbc1787108b77bfb61).

**In one line.** What is common to all components is written once: the form, its needs, the key, the version, the
journal. What a component is *responsible for* is its **role**: a trait of its own, a function name of its own, an
answer of its own and rights of its own.

## Why mix

The owner likes today's traits because each type has its own output and its own implementation, so one sees who is
responsible for what. The winner has one trait, `Component`, one function, `run`, and the type it returns decides the
kind. Both sides are half right.

| | Today | One form with needs |
|---|---|---|
| Who is responsible is visible in the `impl` line | **yes**: `impl PollAction for ..` | no: it stands inside `type Gives = ..` |
| The function says what it does | **yes**: `poll`, `evaluate`, `handle_request` | no: `run` opens a connection, attaches a webhook and does a step |
| Each kind has its own answer | **only some**: control, poll and webhook do; stateless, stateful and agent share the ten variants of `ActionResult` | **yes** |
| Each kind has its own rights | at run time | no: a write is declared by an argument, but any kind may declare one |
| Needs, parameters, key, version, upgrades | written differently for actions, resources, credentials and triggers | **one form for all** |
| Two kinds at once (a batch of jobs) | a new trait for the pair | answers are made of each other |

What the shared `ActionResult` costs today:

- An agent may return `ActionResult::Wait`. It compiles, and the run fails with `RUNTIME:AGENT_WAIT_NOT_SUPPORTED`
  (`crates/engine/src/runtime/error.rs`).
- A stateless action may return `Continue` or `Break`, which mean nothing there. The engine treats them like `Success`
  (`evaluate_edge` in `crates/engine/src/engine/mod.rs`).
- A control action may ask a resource for a write. It compiles, and the engine refuses it when the node runs
  (`crates/engine/src/effect_driver/journal.rs`, "control actions decide flow and must not cause effects").

So the feeling behind today's design is right, and today's code keeps it only in part.

## The three layers

1. **Form**, common to all. A struct whose fields are parameters and needs (`Use<Http>`), at any depth. Key, version,
   upgrades, the lock of published names, the journal of writes.
2. **Role**, exactly one for a component. A trait with its own function names. It decides *who is responsible* and *what
   may be done*.
3. **Answer**, a type that belongs to one role. It decides *how the engine goes on*. Answers are made of each other;
   roles are not.

```rust
#[derive(Form)]
struct Refund { stripe: Use<Http>, charge: String }

#[component("stripe.refund", version = 2)]
impl Step for Refund {
    type Gives = Refunded;
    async fn run(self, cx: Cx<hands::Step>) -> Result<Refunded> { cx.send(&self.stripe, &MakeRefund { charge: self.charge }).await }
}

#[component("stripe.new_charges")]
impl Poll for NewCharges {
    type Event = Charge;
    type Cursor = i64;
    async fn poll(self, after: Option<i64>, cx: Cx<hands::Poll>) -> Result<Polled<Charge, i64>> { .. }
}
```

## The roles

| Role | Function | Answer | Look | Send | Open a secret | Today |
|---|---|---|---|---|---|---|
| `Step` | `run` | data, `Page`, `Batch<Step>`, `Started` job, stream | yes | yes | no | `StatelessAction`, `PaginatedAction`, `BatchAction`, `StreamAction`, `RemoteEffectAction` |
| `Choice` | `choose` | one of its exits, or a stop | yes | no | no | `ControlAction` |
| `Loop` | `turn` | next calls, or done | yes | yes | no | `StatefulAction`, `AgentAction` |
| `Question` | `ask`, `answered` | a wait with a typed form | yes | yes | no | `ActionResult::Wait` |
| `Poll` | `poll` | events and a cursor | yes | no | no | `PollAction` |
| `Webhook` | `attach`, `accept` | events | yes | only `attach` | no | `WebhookAction` |
| `Listener` | `open`, `next` | events, acknowledged later | yes | no | no | `TriggerAction` |
| `Connection` | `open` | a client for others | no | no | yes | `Provider`, `ResourceAction` |
| `Login` | `page`, `trade`, `renew` | a sealed secret | no | no | yes | `Credential` |

Nine roles in place of fourteen author traits (twelve for actions, `Provider`, `Credential`).

Rights belong to the *function*, not only to the role: `Webhook::attach` registers an address, which is a write;
`Webhook::accept` reads a letter and may not send anything. The whole table is a few lines of `impl` in one place
(`may!` in [`prototypes/roles/src/lib.rs`](prototypes/roles/src/lib.rs)).

## What makes a role exclusive

`Component::Role` is an associated type, so a type has exactly one. The role demands its trait (`impl<C: Poll> Role<C>
for role::Poll`) and the trait demands the role (`trait Poll: Component<Role = role::Poll>`). A forgotten function, a
second role or a missing key does not compile. The attribute only writes the common half; the same can be written by hand.

## What was tried

[`prototypes/roles`](prototypes/roles) is a crate without dependencies: five of the nine roles (`Step`, `Choice`,
`Poll`, `Webhook`, `Connection`), four answers of a step, one driver for each role, one book of writes for all.

- `cargo test`: 5 tests pass. Among them: a batch of remote jobs is `Batch<Report>` where `Report` gives `Started`, with
  no trait for the pair.
- `mistakes/run.sh`: 12 wrong programs are refused by rustc and the control compiles
  ([`mistakes/OUTPUT.txt`](prototypes/roles/mistakes/OUTPUT.txt)). Three examples of what it says:

```text
`Cx<k::hands::Choice>` cannot send a write
  = note: only `Step::run` and `Webhook::attach` send; let the workflow put a Step behind this one
`Cx<k::hands::Step>` cannot open a secret
  = note: only `Connection::open` does; everybody else gets the opened client through `Use<..>`
a Step may not give `k::Chosen<Side>`
  = note: a Step gives plain data, a `Page`, a `Batch` of steps or a `Started` job; exits and stops belong to a Choice, events to a Poll or a Webhook
```

The first two mistakes are not caught by the winner: a `Pick` and a poll that send a write compile against
`prototypes/H` once they declare it with `May<Tell>` ([`compare/`](prototypes/roles/compare)). The catalog shows the write, and nothing refuses it.

**Not tried.** `Loop`, `Question`, `Listener`, `Login`, streams; crash and replay; forms read from stored JSON; upgrades;
erasure into a registry of function pointers. The winner's prototype ([`prototypes/H`](prototypes/H), 133 tests) has all of
these with one trait; that they fit under roles is an expectation, not a result.

## The strongest case against it

1. **The tournament already threw out a trait for each kind.** Entrant E had it and left in round 2. The judge: "a trait
   per kind carries no guarantee of its own. `type Gives` forces the same phases"
   ([`arena/r2/verdict-2.md`](arena/r2/verdict-2.md)). The reply here is that the trait now carries rights, which the
   winner's `Gives` does not. The winner could get the same by limiting `May<W>` to
   some kinds, without a trait for each. Whether clear responsibility is worth nine traits is the main question of this
   review. In its favour: a stranger did best with E, seven components of eight ([`arena/r2/attack-people.md`](arena/r2/attack-people.md)).
2. **Strict rights meet untidy services.** Marking a mail as read or deleting a queue message is a write that belongs to a
   poll. The table says no; the winner solves it with a stored request that the engine sends after the run is safe
   (`Polled.ack`). It would have to be the answer here too.
3. **An SDK that wants the token itself.** Here a step never sees a secret. The winner lets a step open one with a written
   reason (`OPENS_LOGIN`), because some client libraries leave no other way.
4. **One node that sends and picks an exit** ("send, and on 404 go there") must become two nodes, or errors must be
   exits of every step.
5. **A role is a public trait.** A tenth role is a new release of the SDK; with one trait it was a new answer type.

## What does not depend on the choice

The form with needs at any depth ([nebula#1299](https://github.com/vanyastaff/nebula/pull/1299), merged) and the journal
that keeps an open request sealed are used by both designs. Only the authoring layer, the third step of the plan, waits
for this decision.
