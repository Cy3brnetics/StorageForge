-- StorageForge schema v78 · sqlite: cloud-init templates (cloudinit_store.py, design 2026-11-26-cloud-init-templates, CT-02)
-- A template is a name and the number of its newest version. Removing it sets removed_at and keeps every version, since a saved plan
-- pins one. A version is the whole body as it was saved (canonical JSON) with its sha256, and is never changed: every save writes a
-- new one, and one no saved plan names may be deleted. At most 200 templates and 100 versions each, kept by the module.
CREATE TABLE cloudinit_templates (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL,
    note             TEXT    NOT NULL DEFAULT '',
    current_version  INTEGER NOT NULL,
    created_by       TEXT    NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    removed_at       INTEGER
);
CREATE UNIQUE INDEX ux_cloudinit_templates_name ON cloudinit_templates (lower(name));

CREATE TABLE cloudinit_template_versions (
    id           INTEGER PRIMARY KEY,
    template_id  INTEGER NOT NULL REFERENCES cloudinit_templates (id),
    version      INTEGER NOT NULL,
    body_json    TEXT    NOT NULL,
    sha256       TEXT    NOT NULL,
    size_bytes   INTEGER NOT NULL,
    author       TEXT    NOT NULL,
    note         TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    UNIQUE (template_id, version)
);
-- on one line, so the migration runs in one transaction (db._OWN_TX reads a line that starts with BEGIN as its own transaction)
CREATE TRIGGER cloudinit_template_versions_no_update BEFORE UPDATE ON cloudinit_template_versions BEGIN SELECT RAISE(ABORT, 'a cloud-init template version is never changed: save a new one'); END;

INSERT INTO schema_version (version, name, applied_at) VALUES (78, 'cloudinit_templates', CAST(strftime('%s','now') AS INTEGER));
