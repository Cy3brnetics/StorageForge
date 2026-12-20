-- StorageForge schema v109 · sqlite: pre-update snapshots (preupdate.py, issue #22). A snapshot of a host's whole root filesystem taken
-- right before its packages change: by the APT and pacman hooks, before StorageForge's own updates (storageforge-update apply and the
-- System updates deploy), or by hand.
-- preupdate_policies: one row per host, what an operator chose: on or off, the backend (auto: the one the scan's root filesystem
-- calls for), retention (keep_last, max_age_days), the size guard (min_free_pct), where a file-level copy goes (copy_dest), whether a
-- snapshot that cannot be taken stops the update (block), which hooks to install and the account storageforge-update runs as,
-- how long a hook may hold the package manager (deadline_min), and whether a deploy disables a pre-update snapshot hook not made by
-- StorageForge (replace_hooks). Typed by people.
-- preupdate_snapshots: one row per snapshot, as the host's record file says (/var/lib/storageforge/preupdate/records.jsonl, read by
-- scans): host, when, backend, what started it, the packages to be changed or the release it came before, the outcome, the size,
-- and whether its restore path was verified (a run of sf-preupdate verify) or tested by a person (restore_tested_*). removed_at: retention
-- took it off the host; the row stays as history.
CREATE TABLE preupdate_policies (
    host            TEXT    PRIMARY KEY,
    enabled         INTEGER NOT NULL DEFAULT 1,
    backend         TEXT    NOT NULL DEFAULT 'auto',
    keep_last       INTEGER NOT NULL DEFAULT 3,
    max_age_days    INTEGER NOT NULL DEFAULT 30,
    min_free_pct    INTEGER NOT NULL DEFAULT 15,
    copy_dest       TEXT    NOT NULL DEFAULT '',
    excludes_json   TEXT    NOT NULL DEFAULT '[]',
    quiesce_json    TEXT    NOT NULL DEFAULT '[]',
    block           INTEGER NOT NULL DEFAULT 0,
    hooks_json      TEXT    NOT NULL DEFAULT '["apt","pacman","updater"]',
    sudo_user       TEXT    NOT NULL DEFAULT '',
    deadline_min    INTEGER NOT NULL DEFAULT 30,
    replace_hooks   INTEGER NOT NULL DEFAULT 0,
    updated_at      BIGINT  NOT NULL,
    updated_by      TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE preupdate_snapshots (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    host                TEXT    NOT NULL,
    snap_id             TEXT    NOT NULL,
    backend             TEXT    NOT NULL DEFAULT '',
    name                TEXT    NOT NULL DEFAULT '',
    trigger_by          TEXT    NOT NULL DEFAULT '',
    created_at          BIGINT  NOT NULL,
    status              TEXT    NOT NULL,
    reason              TEXT    NOT NULL DEFAULT '',
    packages_json       TEXT    NOT NULL DEFAULT '[]',
    command             TEXT    NOT NULL DEFAULT '',
    before_release      TEXT    NOT NULL DEFAULT '',
    kernel              TEXT    NOT NULL DEFAULT '',
    size_bytes          BIGINT,
    atomic              INTEGER NOT NULL DEFAULT 1,
    detail_json         TEXT    NOT NULL DEFAULT '{}',
    post_at             BIGINT,
    removed_at          BIGINT,
    verified_at         BIGINT,
    verify_status       TEXT    NOT NULL DEFAULT '',
    verify_note         TEXT    NOT NULL DEFAULT '',
    restore_tested_at   BIGINT,
    restore_tested_by   TEXT    NOT NULL DEFAULT '',
    restore_note        TEXT    NOT NULL DEFAULT '',
    seen_at             BIGINT  NOT NULL,
    UNIQUE (host, snap_id)
);
CREATE INDEX preupdate_snapshots_host ON preupdate_snapshots (host, created_at);

INSERT INTO schema_version (version, name, applied_at)
VALUES (109, 'preupdate_snapshots', CAST(strftime('%s', 'now') AS INTEGER));
