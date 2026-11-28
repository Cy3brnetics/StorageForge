---
severity: medium
effort: S
status: done
verified: proven
---
# PF-38 Cloud-init secret files can truncate stored values

## What exists

The single-line vault input validator accepts a NUL character. The cloud-init slot reader uses NUL as its delimiter before encoding a secret file.

## Evidence

`storageforge-indexer/storageforge_index/secretstore.py:185` checks single-line input for newlines and length. The separate multiline branch checks for NUL. At `cloudinit.py:1321`, the Bash slot reader stops at the first NUL. A benign ten-byte sample passed the validator and the slot reader returned four bytes. The check used a temporary file and synthetic data.

## Why it matters

A deployed file can silently differ from the value accepted by the vault, breaking software that depends on that value.

## Suggested approach

Enforce the documented NUL restriction on both input paths. Refuse legacy values with a clear deployment error before writing an incomplete file.

## Done when

Both input paths refuse NUL, a legacy value cannot silently produce a truncated file, and normal multiline file secrets retain their bytes.

The fix is implemented and verified in the worktree. Fixed in `91c7c10`.
