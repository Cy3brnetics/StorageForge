---
severity: medium
effort: M
status: done
verified: proven
---
# PF-35 Saving a plan can race template version deletion

## What exists

Saving a change plan resolves its template version before opening the plan write transaction. Deleting a template version checks saved plans inside its own transaction.

## Evidence

`storageforge-indexer/storageforge_index/changes.py:1022` calls plan preparation before `planstore.save`. The transaction starts at `planstore.py:25`. The deletion transaction in `cloudinit_store.py:292` checks the existing plans and deletes the version. On a temporary SQLite database, a second connection deleted v1 after plan preparation and before the real plan write. The plan saved successfully and resolving its stored pin failed with `web-base has no v1`.

## Why it matters

Two ordinary concurrent edits can leave an accepted plan unable to render.

## Suggested approach

Coordinate plan writes that pin a template with deletion of its versions. Use the same lock and transaction boundary for both operations, taking database-specific locking into account.

## Done when

On SQLite and PostgreSQL, if a plan save and deletion overlap, either the version stays pinned by the plan or the plan save reports that the version disappeared.

The fix is implemented and verified in the worktree. Fixed in `d0e793d`.
