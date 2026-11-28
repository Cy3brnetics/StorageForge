---
severity: high
effort: S
status: done
verified: read
---
# SF-56 Exported archive extraction drops native safeguards

## What exists

Native extraction checks the input, verifies the checksum when enabled and present, checks member paths, and stages extraction. The Ansible export has its own script and extracts directly into the destination.

## Evidence

`storageforge-indexer/storageforge_index/steps_archive.py:219` onward implements native extraction. Its sidecar check starts at line 234, and staged extraction at line 243. The exported script at lines 394–419 creates the destination and runs the format-specific extractor there. It does not take the checksum option or call the native member-checking helper. The resulting code paths were reviewed without executing a hostile archive.

## Why it matters

Operators who export a plan lose the same checks they depend on when running it through StorageForge. An extractor failure can also leave files in the live destination.

## Suggested approach

Use the same extraction function for the native script and the Ansible task, with the required helpers and error propagation.

## Done when

Native and exported extraction enforce the same checksum policy, member checks and staging behavior. Existing archive markers still make repeat runs idempotent.

The fix is implemented and verified in the worktree. Fixed in `03ebbef`.
