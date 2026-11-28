---
severity: medium
effort: S
status: done
verified: proven
---
# PF-42 Agent quota pruning can remove extra readings when time moves backward

## What exists

The receiver chooses a cutoff using receipt time and record ID, then deletes a prefix using only record ID.

## Evidence

`storageforge-indexer/storageforge_index/agentreceiver.py:334–343` finds the last row to prune in `received_at, record_id` order and deletes every row for that host with an ID at or below the cutoff. In temporary SQLite, three consecutive rows with decreasing receipt times and a quota of two left zero rows, although the recorded prune count was one. The order mismatch already existed at 0.6.1.

## Why it matters

After a receiver clock correction, pruning can discard recent valid readings or leave the queue over quota. Its event can report the wrong number of removals.

## Suggested approach

Delete the exact rows selected in receipt-time and record-ID order, and report the actual number deleted.

## Done when

A backwards receipt timestamp removes exactly the excess rows. Tied timestamps have a stable order, and other hosts' rows remain intact.

The fix is implemented and the regression tests passed on SQLite and PostgreSQL 16. Fixed in `9a5d667`.
