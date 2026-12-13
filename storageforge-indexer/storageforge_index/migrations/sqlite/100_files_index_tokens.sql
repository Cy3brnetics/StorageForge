-- StorageForge schema v100 · sqlite: SF Files' read tokens (filesindex.py), one row each, so recording a use and revoking cannot
-- overwrite each other (they were one JSON list in settings). sha256 is the token's hash; the token itself is never kept.
-- hosts_json and paths_json are the scope every answer is limited to; write_back lets the token correct a folder it just checked.
-- Made by an admin: backup.ESSENTIAL.
CREATE TABLE files_index_tokens (
    id          TEXT    NOT NULL PRIMARY KEY,
    name        TEXT    NOT NULL,
    sha256      TEXT    NOT NULL UNIQUE,
    hosts_json  TEXT    NOT NULL,
    paths_json  TEXT    NOT NULL,
    write_back  INTEGER NOT NULL DEFAULT 0,
    created_at  BIGINT  NOT NULL,
    created_by  TEXT    NOT NULL,
    expires_at  BIGINT  NOT NULL,
    revoked_at  BIGINT,
    used_at     BIGINT
);
DELETE FROM settings WHERE key = 'files_index.tokens';

INSERT INTO schema_version (version, name, applied_at)
VALUES (100, 'files_index_tokens', CAST(strftime('%s', 'now') AS INTEGER));
