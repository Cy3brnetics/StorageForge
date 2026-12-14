-- StorageForge schema v108 · sqlite: account_invites (invites.py; the table 'invites' is the web UI's own old one). One row per link made for a person: only the SHA-256 of the token is kept, never the
-- token. used_at: the person registered their second factor (the link is spent); password_set_at: they set their password through it;
-- revoked_at: an admin made a new link or took this one back. locked_sha256: the SHA-256 of the locked password hash the account was made with (it is changed or removed only while it still has that hash). The account itself is in the sign-in service's users file, locked until the
-- password is set.
CREATE TABLE account_invites (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL,
    token_sha256    TEXT    NOT NULL UNIQUE,
    role            TEXT    NOT NULL,
    email           TEXT    NOT NULL DEFAULT '',
    created_by      TEXT    NOT NULL,
    created_at      BIGINT  NOT NULL,
    expires_at      BIGINT  NOT NULL,
    used_at         BIGINT,
    revoked_at      BIGINT,
    offer_device    INTEGER NOT NULL DEFAULT 0,
    password_set_at BIGINT,
    locked_sha256   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX account_invites_username ON account_invites (username);

INSERT INTO schema_version (version, name, applied_at)
VALUES (108, 'invites', CAST(strftime('%s', 'now') AS INTEGER));
