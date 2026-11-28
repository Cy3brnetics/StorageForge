---
severity: medium
effort: S
status: done
verified: proven
---
# PF-36 Run-key jobs accept schedules that never occur

## What exists

A backup using a key released at each run accepts a cron expression whose fields parse, even when the calendar never matches it. The controller owns this schedule and the host has no timer for it.

## Evidence

`storageforge-indexer/storageforge_index/moves.py:235` calls the field parser through `scheduler.validate_cron`. `backupjobs.py:128` asks for the next actual occurrence. On a temporary SQLite database, a backup with a February 31 schedule saved and produced its deploy job. With host dispatch replaced by the existing test double, the next-time lookup raised a date error, the controller tick started zero jobs, logged one exception, and left no job-run record. The handler at line 223 only logs the exception. Because the run and verify loop shares that handler, a failed run-time calculation skips the verify calculation for the same job in that pass.

## Why it matters

An operator can install a scheduled backup that will never run and get no failed-run explanation from its timer.

## Suggested approach

Validate that controller-owned schedules can occur before saving them. Handle invalid schedules on existing rows with a visible job failure, and keep independent repository checks eligible.

## Done when

An impossible calendar is rejected at save, supported sparse schedules still work, and an existing invalid schedule reports why it stopped.

The fix is implemented and verified in the worktree. Fixed in `160d11a`.
