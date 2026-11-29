---
severity: medium
effort: M
status: open
verified: proven
---
# PF-47 Dedup housekeeping deletes ordinary files with its temporary prefix

## What exists

Candidate discovery walks the destination and unlinks every entry whose name starts with .sf-dedup-. The rsync command also excludes that pattern at all depths in directory copies.

## Evidence

syncindex.py:136–151 and jobscript.py:651. An ordinary file named .sf-dedup-project-notes in a temporary destination disappeared after running the embedded candidates command. The fixture requested no deletions.

## Why it matters

Destination-only files with that prefix can disappear even on a non-deleting mirror. Matching source files are skipped by directory rsync.

## Suggested approach

Track temporary files that the helper actually created, or isolate its scratch files and scope cleanup to them.

## Done when

Mirror a directory with a similarly named source and destination file. Preserve both under the configured sync policy and still clean up abandoned helper files.
