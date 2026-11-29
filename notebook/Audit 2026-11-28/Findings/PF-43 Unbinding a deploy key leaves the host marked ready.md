---
severity: medium
effort: S
status: done
verified: proven
---
# PF-43 Unbinding a deploy key leaves the host marked ready

## What exists

Connections lists deploy bindings in the SSH bindings card and offers the generic Unbind action for them. The signed deploy section separately reports readiness from the deploy access table.

## Evidence

`storageforge-indexer/storageforge_index/static/adminview.js:84` offers Unbind on every binding for users with key management permission. `server.py:1517` removes a binding without going through the signed deploy access removal flow. In a temporary SQLite fixture, an admin used generic Unbind on a ready host. The request succeeded and removed the binding. The Connections endpoint still listed the host as ready, and the server's readiness check returned true. The remote setup and signed run were test doubles.

## Why it matters

An ordinary key management action can leave StorageForge reporting a host ready even though it no longer has its signed deploy binding. Generic key removal also skips the deploy-removal warning and host cleanup.

## Suggested approach

Keep generic Unbind for ordinary SSH bindings. Require the signed deploy access removal workflow for managed deploy bindings, and give existing inconsistent rows a way to recover.

## Done when

Generic Unbind cannot remove an internal deploy binding, and the Connections page directs administrators to the signed access controls.

## Resolution

The bindings API and vault CLI now refuse generic removal of the exact host binding used by signed deploy enrollment. Connections identifies it as managed under Signed deploy access. For a host left ready by an earlier unbind, an administrator can run Remove access to clean up the host and clear its ready state, then set it up again if needed.
