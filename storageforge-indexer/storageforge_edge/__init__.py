"""SF Edge (alias SFProxy): the edge controller, storageforge-edge, and the node that runs on its exits and sites.

It runs on its own, with or without the StorageForge stack (owner's answer 9): its own SQLite database, its own hybrid signing key,
its own hash-chained audit log, and its own small API. It shares pure code with the main controller by importing it (pqsign, and
sfnet's arithmetic), never
the main controller's database, vault or web app. docs/superpowers/specs/2026-12-12-sf-edge-design.md has the design.

    keys.py      the hybrid key (Ed25519 with ML-DSA-87), its files, signing and verifying
    store.py     the edge controller's database and its schema
    audit.py     the hash-chained audit log
    tokens.py    enrolment tokens: made once, shown once, kept as a hash
    bundles.py   signed, numbered config bundles, made on the controller and checked on the node
    controller.py  the controller's data folder, enrolment, bundles and reports, for the API and the CLI
    seal.py      sealing a small secret to one node: X25519 + ML-KEM-1024, HKDF-SHA512, AES-256-GCM
    edgenet.py   the edge network, sfedge: members, who peers with whom, preshared keys, and the node setting its interface up
    edgesites.py sites, their allow lists and targets; targets.conf, and the connector's nftables and nginx made from it
    publish.py   the next bundle for every node whose part of the network, or whose site files, changed
    app.py       the API
    cli.py       storageforge-edge
    node.py      storageforge-edge-node: join, pull, verify, apply
    site.py      storageforge-edge-site: the site connector, a node of kind site with its firewall and nginx

SF Edge has no version of its own: it is StorageForge's, storageforge_index.__version__.
"""
