---
severity: medium
effort: S
status: done
verified: read
---
# PF-34 Archive verification toggles ignore false

## What exists

Turning off local compression verification still runs the verification. Turning off native extraction checksum verification still checks an existing sidecar.

## Evidence

`storageforge-indexer/storageforge_index/changes.py:321` emits false as an empty argument. In `steps_archive.py:119` and `:219`, Bash parameter expansion replaces an empty argument with 1. The local compression guard at line 195 and extraction guard at line 234 then act as enabled. The code was traced without running compression or extraction. The archive writer also writes a checksum sidecar unconditionally at line 209, which needs to be reconciled with the compression field label.

## Why it matters

A user can opt out in the plan and still pay the cost of verification or have extraction refused because of a sidecar.

## Suggested approach

Carry false explicitly into these two Bash functions and preserve the default for older plans. Decide whether the compression control covers just round-trip verification or sidecar creation too, then align the label with that behavior.

## Done when

Both emitters preserve explicit false, true, and the default for a missing option. The field label describes what happens to the sidecar.

The fix is implemented and verified in the worktree. Fixed in `03ebbef`.
