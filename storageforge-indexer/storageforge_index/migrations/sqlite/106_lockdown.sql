-- StorageForge schema v106 · sqlite: lockdown, administration only over the storage network (lockdown.py, steps_lockdown.py), observe first.
-- lockdown: one row per host the operator set up for it. mode is what the last plan asked for (observe, enforce, absent); ports the
-- operator added beside the panels a reading found (ports_json); exempt_json the reviewed exemptions ({cidr | iface, ports, why});
-- breakglass_json how a person gets in when the private network is down; acks_json the typed, audited acknowledgements (a single
-- path, skipping observe); since when the host confirmed its current mode, observe_since when it first confirmed observe (the 24 h
-- an enforce waits for). Typed by people: backup.ESSENTIAL. Nothing here is secret.
-- sfnet_path_drills: what the last sfnet-path-drill on a member said of each pair it steers (two independent paths or one).
-- platform_connections.connect_via: the storage network address an API connection is reached at, its certificate still pinned by
-- fingerprint and its name (SNI) unchanged.
CREATE TABLE lockdown (
    host            TEXT    PRIMARY KEY,
    mode            TEXT    NOT NULL DEFAULT 'absent',
    ports_json      TEXT    NOT NULL DEFAULT '[]',
    exempt_json     TEXT    NOT NULL DEFAULT '[]',
    breakglass_json TEXT    NOT NULL DEFAULT '[]',
    acks_json       TEXT    NOT NULL DEFAULT '{}',
    lifeline        INTEGER NOT NULL DEFAULT 1,
    since           BIGINT,
    observe_since   BIGINT,
    plan_id         BIGINT,
    confirmed_at    BIGINT,
    lifeline_at     BIGINT,
    updated_by      TEXT    NOT NULL DEFAULT '',
    updated_at      BIGINT  NOT NULL DEFAULT 0
);

CREATE TABLE sfnet_path_drills (
    host    TEXT   NOT NULL,
    peer    TEXT   NOT NULL,
    result  TEXT   NOT NULL,
    at      BIGINT NOT NULL,
    PRIMARY KEY (host, peer)
);

ALTER TABLE platform_connections ADD COLUMN connect_via TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (106, 'lockdown', CAST(strftime('%s', 'now') AS INTEGER));
