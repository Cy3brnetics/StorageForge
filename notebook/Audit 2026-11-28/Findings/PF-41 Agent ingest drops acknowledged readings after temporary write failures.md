---
severity: medium
effort: M
status: done
verified: proven
---
# PF-41 Agent ingest drops acknowledged readings after temporary write failures

## What exists

The receiver acknowledges readings after saving them to its queue. The journal and plugin drains remove queued readings after an exception from the application write, even when no application data was saved.

## Evidence

`storageforge-indexer/storageforge_index/agentreceiver.py:332` returns an acknowledgement after the queue write. In `agentingest.py:51–57`, a failed journal write is logged and the host's selected rows are still deleted. In `agentplugins.py:87–102`, a plugin's row is added to the deletion list before processing. On temporary SQLite, injecting a one-off operational error at each drain's write boundary caused both queued readings to disappear with zero successful ingests. The broad exception handling predates 0.6.1 and survived consolidation into the shared deletion helper.

## Why it matters

A temporary write problem can permanently lose already acknowledged logs or monitoring events. The journal write and its push status also commit separately, so a partially successful ingest can leave inconsistent status.

## Suggested approach

Distinguish invalid input from temporary write failures. Commit application changes and successful dequeue together. Leave retryable readings queued, while isolating and counting invalid ones so they do not block later valid records.

## Done when

A temporary write failure retains queued data for retry. A successful retry stores it once. An invalid item cannot block other valid readings, and journal status advances with the stored lines.

The fix is implemented and the regression tests passed on SQLite and PostgreSQL 16. Fixed in `9a5d667`.
