"""SF Edge (alias SFProxy): the edge controller, storageforge-edge, and the node that runs on its exits and sites.

It runs on its own, with or without the StorageForge stack (owner's answer 9): its own SQLite database, its own hybrid signing key,
its own hash-chained audit log, and its own small API. It shares pure code with the main controller by importing it (pqsign), never
the main controller's database, vault or web app. docs/superpowers/specs/2026-12-12-sf-edge-design.md has the design.

    keys.py      the hybrid key (Ed25519 with ML-DSA-87), its files, signing and verifying
    store.py     the edge controller's database and its schema
    audit.py     the hash-chained audit log
    tokens.py    enrolment tokens: made once, shown once, kept as a hash
    bundles.py   signed, numbered config bundles, made on the controller and checked on the node
    controller.py  the controller's data folder, enrolment, bundles and reports, for the API and the CLI
    app.py       the API
    cli.py       storageforge-edge
    node.py      storageforge-edge-node: join, pull, verify, apply

SF Edge has no version of its own: it is StorageForge's, storageforge_index.__version__.
"""
