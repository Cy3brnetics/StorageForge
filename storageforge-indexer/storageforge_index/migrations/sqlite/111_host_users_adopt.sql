-- StorageForge schema v111 · sqlite: adopting host accounts (hostusers.adopt). adopt: someone with hosts.command chose to take over
-- the accounts of this name that were on a host before StorageForge (an audited action of its own); without it such an account is a
-- conflict and is never changed. adopt_uid and adopt_hosts_json: the UID and the hosts it was adopted with. A host adopts only an
-- account with exactly that UID, and only if it is one of those hosts, so changing the row's UID or hosts later adopts nothing new.
ALTER TABLE host_users ADD COLUMN adopt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE host_users ADD COLUMN adopt_uid INTEGER;
ALTER TABLE host_users ADD COLUMN adopt_hosts_json TEXT NOT NULL DEFAULT '[]';

INSERT INTO schema_version (version, name, applied_at)
VALUES (111, 'host_users_adopt', CAST(strftime('%s', 'now') AS INTEGER));
