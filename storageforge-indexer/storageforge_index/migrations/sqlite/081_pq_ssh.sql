-- StorageForge schema v81 · sqlite: post-quantum SSH key exchange (pqpolicy.py). The policy itself is the settings key crypto.ssh_kex.
-- An exception lets one host or network device be reached with classical key exchange too, while the policy is strict: who
-- granted it, when, why and until when. One per subject and kind, named exactly: there is no wildcard.
CREATE TABLE pq_exceptions (
    exception_id  INTEGER PRIMARY KEY,
    kind          TEXT    NOT NULL,                 -- ssh-kex
    subject_type  TEXT    NOT NULL,                 -- host or device
    subject       TEXT    NOT NULL,                 -- the host's or the device's name
    reason        TEXT    NOT NULL,
    granted_by    TEXT    NOT NULL,
    granted_at    BIGINT  NOT NULL,
    expires_at    BIGINT,                           -- NULL: until someone removes it
    UNIQUE (kind, subject_type, subject)
);

-- What each SSH server offered for key exchange, as its KEXINIT said (a probe that never logs in) or as ssh's refusal quoted it.
-- Everything in a row is the server's claim; the names were length- and character-checked before they were stored.
CREATE TABLE host_kex (
    subject_type  TEXT    NOT NULL,                 -- host, device, or address for a machine that is neither yet
    subject       TEXT    NOT NULL,
    port          INTEGER NOT NULL,
    address       TEXT,
    offered       TEXT    NOT NULL DEFAULT '',      -- comma-separated, in the server's order
    pq            TEXT    NOT NULL DEFAULT '',      -- the post-quantum ones among them
    banner        TEXT,
    source        TEXT    NOT NULL DEFAULT 'probe', -- probe or ssh (a refusal's "Their offer")
    probed_at     BIGINT  NOT NULL,
    error         TEXT,
    PRIMARY KEY (subject_type, subject, port)
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (81, 'pq_ssh', CAST(strftime('%s', 'now') AS INTEGER));
