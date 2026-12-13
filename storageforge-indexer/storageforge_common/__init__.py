"""What StorageForge's own web services share: a hash-chained audit, private key files, white-label, and TLS on their own
certificates. SF Files uses the controller's Authelia support through storageforge_files.authn.

Written from SF Edge's controller (storageforge_edge on the proxy branch), whose modules of the same names these were, with every name
of the edge's own made a parameter. SF Files uses them on main; when main is next merged into proxy, the edge keeps its names as aliases
of these (docs/superpowers/specs/2026-12-12-sf-files-design.md, *Shared with SF Edge*). Nothing here opens a database of its own or reads
a setting: a caller passes what it keeps.

    audit      an append-only, hash-chained audit table, keyed (HMAC-SHA256)
    keyfiles   private files: written 0600 once, read only when nobody else can
    brand      white-label checks and images
    tls        self-signed certificates and a TLS 1.3 server with hybrid groups first
"""
