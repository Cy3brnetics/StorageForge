---
severity: medium
effort: M
status: open
verified: proven
---
# PF-49 A saved schedule can retarget after SQLite reuses a task ID

## What exists

A saved schedule pins a numeric task reference. The deletion route permits removing a scheduled task, and SQLite can reuse its identifier.

## Evidence

scheduler.py:436–449,679–704, server.py:1906–1911 and migrations/sqlite/011_storage_tasks.sql:5. Creating a task, referencing it from a schedule, deleting it and saving another task returned ID 1 for both. The saved schedule resolved the second task.

## Why it matters

An operator can redeploy a schedule that now runs another task. An already installed timer changes when redeployed.

## Suggested approach

Guard deletion of referenced targets or give references durable identities and handle missing targets explicitly. Check the analogous move and change plan references.

## Done when

Deleting or replacing a referenced task must never cause a saved schedule to select a different task, on either database.
