---
severity: high
effort: M
status: done
verified: proven
---
# PF-45 Off-box backup can prune the last restorable copy

## What exists

The SQLite off-box receiver publishes on end-of-input and applies retention immediately.

## Evidence

backup.py:139–155,189–197 and deploy.py, the feed() writer in run(). The encrypted iterator emits the header before opening the source. The writer catches OSError and closes stdin. A local Bash receiver standing in for SSH, with retention set to one and a missing source, exited successfully. Only the new 38-byte file remained. decrypt_file rejected it.

## Why it matters

A successful backup entry can accompany loss of the last good off-box copy.

## Suggested approach

Propagate producer errors and have the receiver validate a completion marker or expected size and digest before publishing or pruning.

## Done when

Inject a read failure after the header and midway through a file. The copy must fail, and the previous restorable backup must survive.

## Resolution

Off-box transfers now append a SHA-256 digest only after the encrypted stream completes. The receiver verifies the digest in a temporary file before publishing or applying retention. The published encrypted backup keeps its existing format. Focused tests passed for a missing source, an interrupted stream, a corrupted transfer and successful decryption of the published backup.
