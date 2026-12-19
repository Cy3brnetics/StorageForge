-- StorageForge schema v110 · sqlite: host accounts managed in bulk (hostusers.py). One row per Linux account StorageForge keeps the same on
-- every enrolled host it names (hosts_json '[]' = all of them), with its Samba password kept in step when samba = 1. No password is
-- stored here or anywhere: one is sent on the signed runner's stdin when it is made or changed, and given back once, as a CSV.
-- removed_at: deleted from the list; each sync still takes the account off the hosts StorageForge made it on, until it is forgotten.
-- host_command: the last person to change the row or set its password also had hosts.command. Without it, an account that is already
-- on a host is changed there only when the host shows it unprivileged (no privileged group, no sudo or doas rule, UID 1000 or more).
-- adopt: someone with hosts.command chose to take over accounts of this name that were on a host before StorageForge (an audited
-- action of its own). Without it such an account is a conflict and is never changed.
CREATE TABLE host_users (
    username             TEXT     NOT NULL PRIMARY KEY,
    uid                  INTEGER,
    full_name            TEXT     NOT NULL DEFAULT '',
    shell                TEXT     NOT NULL DEFAULT '/bin/bash',
    groups_json          TEXT     NOT NULL DEFAULT '[]',
    hosts_json           TEXT     NOT NULL DEFAULT '[]',
    samba                INTEGER  NOT NULL DEFAULT 0,
    locked               INTEGER  NOT NULL DEFAULT 0,
    remove_home          INTEGER  NOT NULL DEFAULT 0,
    host_command         INTEGER  NOT NULL DEFAULT 0,
    adopt                INTEGER  NOT NULL DEFAULT 0,
    created_by           TEXT,
    created_at           BIGINT   NOT NULL,
    updated_by           TEXT,
    updated_at           BIGINT   NOT NULL,
    password_changed_at  BIGINT,
    removed_at           BIGINT
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (110, 'host_users', CAST(strftime('%s', 'now') AS INTEGER));
