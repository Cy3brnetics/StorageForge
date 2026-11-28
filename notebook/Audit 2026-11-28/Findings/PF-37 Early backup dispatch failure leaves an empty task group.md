---
severity: low
effort: S
status: done
verified: proven
---
# PF-37 Early backup dispatch failure leaves an empty task group

## What exists

The backup task records an early dispatch failure in job history. Its deploy group can disappear before it reports a terminal result to the UI.

## Evidence

`storageforge-indexer/storageforge_index/backupjobs.py:147` catches dispatch errors and returns normally after recording a failed job run. `deploy.py:682` marks the task row failed only when its callback raises. A normal return deletes the task row in anticipation of child runs. The polling condition in `static/deployview.js:112` requires a nonempty group. In temporary SQLite, the real task wrapper with an injected dispatch exception before child-row creation left one job-history row and zero deploy-group rows.

## Why it matters

An operator looking at a manual run or check can be left polling after its failure was recorded elsewhere.

## Suggested approach

Preserve a failed task row when dispatch fails before creating a child run. Retain the job-history entry.

## Done when

A pre-dispatch exception produces a failed terminal group and a failed job-history entry, and ordinary runs still use their child rows.

The fix is implemented and verified in the worktree. Fixed in `160d11a`.
