---
severity: medium
effort: M
status: done
verified: proven
---
# PF-40 A failed inventory read can publish new token metadata

## What exists

The common platform reader saves the token permission read-back and its expiry before the inventory read completes. The inventory is replaced in a separate write, followed by a connection status update.

## Evidence

`storageforge-indexer/storageforge_index/apiread.py:64–79` stores read-back before taking inventory and performing the final certificate check. `apireadback.py:141` also updates token expiry as part of storing read-back. In temporary SQLite, a local Proxmox fixture established a successful read with an exact token verdict. A second read obtained changed token metadata and then received an injected certificate-change error at the inventory boundary. The connection reported the certificate change and retained its earlier objects, but the newly read overprivileged token verdict and changed expiry had already been published.

## Why it matters

The connection can present metadata and inventory from different attempts even though the later read was marked failed. The token verdict and expiry drive separate notifications.

## Suggested approach

Publish the inventory, token read-back, expiry and success status in one transaction after the last fatal check. Preserve the failure and certificate-change reporting paths.

## Done when

A late failure records the failed attempt and leaves the prior successful snapshot intact. A successful read publishes the new values together.

The fix is implemented and the regression tests passed on SQLite and PostgreSQL 16. Fixed in `c647105`.
