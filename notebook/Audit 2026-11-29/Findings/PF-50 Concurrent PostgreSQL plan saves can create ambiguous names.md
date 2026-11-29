---
severity: medium
effort: M
status: open
verified: proven
---
# PF-50 Concurrent PostgreSQL plan saves can create ambiguous names

## What exists

Plan saves check names case-insensitively, while the database uniqueness constraints compare the stored spelling.

## Evidence

planstore.py:25–35 and migrations/postgres/006_move_plans.sql, 009_change_plans.sql and 011_storage_tasks.sql. Two task saves synchronized after the clash check both succeeded on PostgreSQL 16, creating nightly and Nightly. scheduler.py:679–691 also looks up names case-insensitively.

## Why it matters

Operators can have two distinct plans or tasks that name resolution treats as identical.

## Suggested approach

Reconcile existing duplicates and enforce uniqueness on the normalized name in each store.

## Done when

Two concurrent saves with case variants must yield one committed row and one clear name-conflict response.
