---
severity: medium
effort: S
status: open
verified: proven
---
# PF-53 Unreadable PBS datastore inventory clears backup warnings

## What exists

The Proxmox Backup Server parser reports whether the datastore list was readable. The reader discards that flag and commits the resulting empty collection.

## Evidence

apipbs.py:90–105 and apiread.py:31–43,72–86. A local TLS PBS fixture first returned two stores and three snapshots, then a successful HTTP response with the wrong shape. The second read returned zero stores and snapshots and no skipped entries. The stale backup, failed verification and datastore-full warnings disappeared from the computed problems.

## Why it matters

A platform response-format failure can make the dashboard look healthy while the backups remain unverified.

## Suggested approach

Treat an unreadable mandatory datastore list as a failed refresh. Keep the previous objects and report the failure.

## Done when

Check a valid empty list and an unreadable response separately. Only the valid empty list should clear old inventory.
