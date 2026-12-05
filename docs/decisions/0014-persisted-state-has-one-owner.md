# ADR 0014: Persisted state has one owner

Status: accepted.

## Problem

Several persisted state machines change state from more than one place, so no
single function shows which transitions are legal. Duplicated logic has
already drifted: per-target baseline readiness checked history age while the
group rule also counted windows, and the condition latch's transitions were
split between the core crate and the store's `commit_run`.

## Decision

1. Every persisted state value has one owner: the function, or the type whose
   methods, decide its transitions. Other code supplies inputs and carries out the effects the
   owner returns. Persistence code stores the value the owner produced and
   never chooses one. Creating a record in its initial state is not a
   transition.
2. Where the compiler can enforce ownership, it does: state fields are private
   to the owner's module, readable through accessors, and restored from
   storage through one constructor.
3. The owner checks the stored source state in the same transaction as the
   write and fails instead of writing when that source is not allowed.
4. A value derived from state or history, such as readiness or an exit reason,
   has one function. Callers do not recompute it.
5. Each owner has a test that enumerates its state and input combinations, and
   [BEHAVIOR](../BEHAVIOR.md) describes its transitions.

Schema migrations are exempt. They rewrite stored history in one transaction
under [MIGRATION](../MIGRATION.md).

## Enforcement

The [state registry](../ARCHITECTURE.md#state-ownership) lists each machine,
its owner, and its known exceptions. A store test lists the functions allowed to
write each state table, so a new writer fails the gate until that list and the
registry change together. Removing an exception removes it from both.
