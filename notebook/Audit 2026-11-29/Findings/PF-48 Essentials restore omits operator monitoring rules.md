---
severity: medium
effort: S
status: open
verified: proven
---
# PF-48 Essentials restore omits operator monitoring rules

## What exists

The essentials table list classifies log rules and notification mutes as rebuildable. Seeding restores built-in rules.

## Evidence

backup.py:33–57,111–127 and logrules.py:103–115. A temporary SQLite database held one custom rule and one indefinite mute created through the application. An essentials backup and restore left zero of either.

## Why it matters

Recovery silently discards monitoring configuration that a rescan cannot recreate.

## Suggested approach

Include operator rules and mutes in essentials backups and reconcile seeded rows by their stable identifiers.

## Done when

Round-trip custom and customized built-in rules, a mute and its expiry through an essentials restore.
