---
severity: medium
effort: M
status: done
verified: read
---
# SF-58 Password hashes share the vault file namespace

## What exists

The same host directory holds raw vault values under their names and generated cloud-init password hashes under names formed by appending a suffix.

## Evidence

`storageforge-indexer/storageforge_index/names.py:11` allows dots in stored names. `secretstore.py:413–416` emits raw names and suffixed names in the same payload, and `secretstore.py:448–452` writes both into the same directory with replacement. `cloudinit.py:1313–1314` reads a password hash from the derived filename. The name derivation and filesystem paths were checked statically.

## Why it matters

Independently named credentials can resolve to the same host file. A legitimate secret delivery can replace a password hash or a raw value, and deployments can then fail or consume the wrong material.

## Suggested approach

Give generated password hashes a separate namespace from raw deliveries, and define how standalone scripts and hosts with legacy files migrate.

## Done when

Every legal raw secret name stays distinct from generated password hashes, regardless of delivery order, and standalone deployment has a documented compatibility path.

The fix is implemented and verified in the worktree. Fixed in `91c7c10`.
