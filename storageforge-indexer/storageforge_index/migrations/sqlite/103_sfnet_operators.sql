-- StorageForge schema v103 · sqlite: operator devices on the storage network (sfnetdevices.py), people's laptops and phones that reach the
-- members' administration ports through two access hubs (docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, Phase 5).
-- Each has two /32s from the operator slice, address_a homed to hub_a and address_b to hub_b, and one WireGuard public key, made on the
-- device unless key_made_here (then its private half is a vault secret, sfnet-device-<id>-key). profile_a_at and profile_b_at: when the
-- profile of each path, which carries the pair's preshared key, was last given out. A revoked row stays, so its addresses and key are never
-- handed on. Nothing here is secret, but it is typed by people: backup.ESSENTIAL.
CREATE TABLE sfnet_operators (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL,
    name          TEXT    NOT NULL,
    public_key    TEXT    NOT NULL,
    key_made_here INTEGER NOT NULL DEFAULT 0,
    address_a     TEXT    NOT NULL,
    address_b     TEXT    NOT NULL,
    hub_a         TEXT    NOT NULL,
    hub_b         TEXT    NOT NULL,
    profile_a_at  BIGINT,
    profile_b_at  BIGINT,
    created       BIGINT  NOT NULL,
    created_by    TEXT    NOT NULL DEFAULT '',
    revoked       BIGINT
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (103, 'sfnet_operators', CAST(strftime('%s', 'now') AS INTEGER));
