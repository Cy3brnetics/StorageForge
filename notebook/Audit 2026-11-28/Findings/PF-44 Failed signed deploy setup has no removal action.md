---
severity: medium
effort: S
status: done
verified: proven
---
# PF-44 Failed signed deploy setup has no removal action

## What exists

The host-side installer runs and the deploy key is bound before StorageForge tests a signed command. If that probe fails, the host is marked failed. The signed deploy access panel offers removal only for ready hosts.

## Evidence

`storageforge-indexer/storageforge_index/deploy.py:342–355` keeps the binding and records failed when the probe returns a failure. The action choice at `static/adminview.js:186` shows setup for a failed host, and only a ready host gets removal. A temporary SQLite fixture with a successful installer double and a failed signed probe retained one deploy binding and recorded the host as failed. No real host was modified.

## Why it matters

A failed setup may already have installed the account, authorized key, sudoers rule and runner. An administrator who decides to back out has no removal action on that row.

## Suggested approach

Offer the existing signed access removal flow to an administrator when an installation may have left host or controller state, including after a failed probe. Keep retry available.

## Done when

A failed setup can be retried or removed through Admin Connections, and removal continues to use the existing host cleanup flow.

## Resolution

After a failed probe, Admin Connections and Deploy offer Retry setup and Remove access. Removal requires access management permission and uses the existing host cleanup form. Connections refreshes both the host state and SSH bindings when the operation finishes.
