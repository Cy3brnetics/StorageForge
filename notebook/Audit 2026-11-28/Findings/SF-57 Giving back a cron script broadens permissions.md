---
severity: medium
effort: M
status: done
verified: read
---
# SF-57 Giving back a cron script broadens permissions

## What exists

Backup takeover stops a run-parts script by clearing all execute bits. Give back adds owner execute and group and other read and execute bits.

## Evidence

`storageforge-indexer/storageforge_index/backtakeover.py:298` clears execute with `chmod a-x`. The branch at line 372 uses `chmod u+x,go+rx` when the script is no longer executable. The schedule record built by `_entry` at line 117 keeps no original mode. Tracing these two changes shows an owner-only script at mode 0700 becomes 0755 after takeover and give back. No host script was executed for this check.

## Why it matters

The operation can make a previously private backup script readable to local users. Such a script can include a repository location or inline credentials.

## Suggested approach

Preserve the original mode when pausing a script and restore it on give back. For existing takeover records without mode information, use a conservative recovery that preserves the script's current read permissions.

## Done when

A private script returns to its original mode after takeover and give back, and another schedule type still follows its existing restoration path.

The fix is implemented and verified in the worktree. Fixed in `160d11a`.
