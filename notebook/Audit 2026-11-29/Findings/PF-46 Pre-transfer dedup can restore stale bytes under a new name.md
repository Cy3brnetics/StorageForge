---
severity: high
effort: M
status: done
verified: proven
---
# PF-46 Pre-transfer dedup can restore stale bytes under a new name

## What exists

The source hash cache reuses a digest when size, inode, mtime and algorithm match. A remote-source mirror uses that digest to build a missing file from another name at the destination.

## Evidence

syncindex.py:92–105,246–306 and jobscript.py:487–508. In a temporary tree, an eight-byte source file was rewritten in place and its original mtime restored. The hashes command emitted the previous digest. The candidates and apply commands reused the destination’s old copy. The final ordinary rsync -a returned success with 11111111 at the destination and 22222222 at the source.

## Why it matters

A successful mirror can contain obsolete data. This affects pre-transfer dedup with the default rsync quick check when an application preserves timestamps.

## Suggested approach

Validate cached hashes against a reliable change indicator such as ctime and device identity. Recheck the source while hashing and avoid publishing a prefilled file when it changed.

## Done when

Rewrite a source in place with the same length and timestamp. A remote-source mirror with dedup must copy the new bytes when another destination file contains the old bytes.

## Resolution

Source hash cache hits now require matching ctime and filesystem device as well as size, mtime, inode and algorithm. The helper adds both fields to existing indexes and recomputes older cached hashes on their next use. It rechecks the file metadata after hashing. The focused test passed against an older index and verified a new digest after a same-size rewrite that restored the old mtime.
