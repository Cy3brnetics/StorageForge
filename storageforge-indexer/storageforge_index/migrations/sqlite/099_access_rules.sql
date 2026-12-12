-- StorageForge schema v99 · sqlite: access rules (accessrules.py), first match with default deny. Shared by the StorageForge network's
-- default deny on sf0 (scope 'sfnet') and, on the proxy branch, SF Edge's resources (scope 'edge:<resource>').
-- access_lists: named, shared rule lists; entries_json is a list of addresses, networks, ranges, country:XX and asn:N.
-- access_rules: each scope's rules in the order they are tried, position 1 first; no row matching means deny. match_json is the rule's
-- match object, groups_json the Authelia groups a require-group rule lets through. Typed by people: backup.ESSENTIAL.
-- access_counters: per scope, host and rule (or self rule, member, default deny), the packet and byte counters a reading last saw,
-- when the counter was first seen and when it last went up, for the Traffic tab and the rules that matched nothing for 30 days.
-- A reading makes them again: backup.REBUILDABLE. Nothing here is secret.
CREATE TABLE access_lists (
    name          TEXT    NOT NULL PRIMARY KEY,
    entries_json  TEXT    NOT NULL DEFAULT '[]',
    comment       TEXT    NOT NULL DEFAULT '',
    updated_at    BIGINT  NOT NULL DEFAULT 0,
    updated_by    TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE access_rules (
    scope         TEXT    NOT NULL,
    position      INTEGER NOT NULL,
    match_json    TEXT    NOT NULL DEFAULT '{}',
    action        TEXT    NOT NULL,
    groups_json   TEXT    NOT NULL DEFAULT '[]',
    comment       TEXT    NOT NULL DEFAULT '',
    updated_at    BIGINT  NOT NULL DEFAULT 0,
    updated_by    TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (scope, position)
);

CREATE TABLE access_counters (
    scope         TEXT    NOT NULL,
    host          TEXT    NOT NULL,
    rule_key      TEXT    NOT NULL,
    packets       BIGINT  NOT NULL DEFAULT 0,
    bytes         BIGINT  NOT NULL DEFAULT 0,
    first_seen    BIGINT  NOT NULL,
    last_hit      BIGINT,
    read_at       BIGINT  NOT NULL,
    PRIMARY KEY (scope, host, rule_key)
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (99, 'access_rules', CAST(strftime('%s', 'now') AS INTEGER));
