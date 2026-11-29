---
severity: medium
effort: M
status: open
verified: proven
---
# PF-52 Agent stops following a live journal after a transient read error

## What exists

A refresh error marks a tracked journal as done. The reader then remembers its file ID as finished and skips it on rediscovery.

## Evidence

agent/src/journal.rs:408,479–482,528–531. A temporary systemd journal fixture restored the same file after a transient header error and appended an entry. The reader tracked zero files and returned no new entry.

## Why it matters

Subsequent log entries can go missing for the life of that reader or journal file.

## Suggested approach

Retry temporarily unreadable live files from their last cursor. Mark a file finished only after confirming archive exhaustion.

## Done when

After a temporary read error, appended entries from the recovered journal are delivered once.
