"""SF Files: one library of every file on every host StorageForge manages (docs/superpowers/specs/2026-12-12-sf-files-design.md).

A container of its own (`storageforge-files`), signed in through an Authelia of its own beside it (authn.py). It browses
StorageForge's index through the main controller's read API (index.py), checks the one folder in view on its host (verify.py over
transport.py), and reaches a host for one file at a time. Phase 1 is read-only: nothing here writes to a host or to the index.
"""
