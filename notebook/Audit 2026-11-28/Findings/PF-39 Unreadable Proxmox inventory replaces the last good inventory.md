---
severity: medium
effort: S
status: done
verified: proven
---
# PF-39 Unreadable Proxmox inventory replaces the last good inventory

## What exists

The Proxmox VE reader treats an unreadable cluster resource response as a skipped line and publishes the rest of the reading. The common store replaces the connection's previous objects.

## Evidence

`storageforge-indexer/storageforge_index/apipve.py:107` parses the central resource list. On an unrecognized shape, the reader adds a skipped line and continues. At `apiread.py:77`, the common write replaces the previous inventory and sets the connection to read OK. In the local TLS fixture, a valid response stored four guests. Replacing the resource result with a dictionary where the API expects a list left zero stored guests and reported the connection as OK, with an unreadable-resource line. The unreadable-response branch already existed at the 0.6.1 baseline and remains in the consolidated reader.

Code review found related leads in the Portainer and Dockhand environment reads and the Komodo server read. Each discards the parser's unreadable flag. Pangolin pagination stops on an unreadable page and returns the items collected so far. These paths were reviewed statically and did not receive a separate reproduction.

## Why it matters

An unavailable inventory can appear as an empty cluster. Views and alerts that depend on its guests or storage then lose the last good data.

## Suggested approach

Fail the read when the required resource list is unreadable. Continue accepting a valid empty list and keep the current behavior for optional endpoints.

## Done when

A malformed resource response records a failed read and preserves the earlier objects. A valid empty inventory still replaces earlier objects.

The fix is implemented and the regression tests passed on SQLite and PostgreSQL 16. Fixed in `c647105`.
