---
severity: medium
effort: S
status: done
verified: proven
---
# EQ-10 Inline code stops the wiki build

## What exists

The wiki builder scans document lines for Markdown links. It skips fenced code but still scans inline code.

## Evidence

`docs/build-wiki.py:19` defines the link regex and line 73 applies it. Running `python3 docs/build-wiki.py --out` with a temporary output directory failed with a broken-link error pointing at the hostname regex in the cloud-init design specification.

## Why it matters

The builder exits before wiki publication.

## Suggested approach

Preserve inline code spans when converting links. Continue validating actual Markdown links on the same line.

## Done when

The full wiki build succeeds, leaves the inline regex unchanged, and still validates a real link adjacent to inline code.

The fix is implemented and verified in the worktree. Fixed in `6087ba1`.
