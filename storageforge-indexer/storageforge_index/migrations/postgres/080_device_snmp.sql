-- StorageForge schema v80 · postgres: the SNMPv3 auth and privacy protocols a device is read with. NULL is SHA and AES,
-- which is what every SNMP device was read with before. Neither is a secret: the passphrases stay in the vault.
ALTER TABLE network_devices ADD COLUMN snmp_auth TEXT;
ALTER TABLE network_devices ADD COLUMN snmp_priv TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (80, 'device_snmp', EXTRACT(EPOCH FROM now())::BIGINT);
