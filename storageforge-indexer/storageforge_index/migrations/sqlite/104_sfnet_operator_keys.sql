-- StorageForge schema v104 · sqlite: operator devices (sfnetdevices.py). No two devices share an address or a key, so two enrolments at
-- once cannot both take the same two /32s: the second is refused here and picks again. profile_a_key and profile_b_key: the hub's
-- public key the profile of each path was written with, so a hub whose key changed since says to download that path again.
CREATE UNIQUE INDEX sfnet_operators_address_a ON sfnet_operators (address_a);
CREATE UNIQUE INDEX sfnet_operators_address_b ON sfnet_operators (address_b);
CREATE UNIQUE INDEX sfnet_operators_public_key ON sfnet_operators (public_key);
ALTER TABLE sfnet_operators ADD COLUMN profile_a_key TEXT;
ALTER TABLE sfnet_operators ADD COLUMN profile_b_key TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (104, 'sfnet_operator_keys', CAST(strftime('%s', 'now') AS INTEGER));
