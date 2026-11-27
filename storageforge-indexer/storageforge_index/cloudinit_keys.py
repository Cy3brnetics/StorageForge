"""The top-level cloud-config keys cloud-init knows, vendored from its JSON schema (design 2026-11-26-cloud-init-templates, CT-03).

A template's extra block may only use keys from this list without a warning: a key that is not here is one cloud-init would ignore,
or one a newer cloud-init knows, so it is a warning and never a refusal (step 10 of the extra block). The refusals of steps 4 to 9
come first, in cloudinit_extra, whatever this list holds.

To refresh it, fetch the schema named in SOURCES (the file itself, not a page about it), then print the new list with
    python -m storageforge_index.cloudinit_keys schema-cloud-config-v1.json
and paste it over KEYS, with the new date in FETCHED and the commit in SOURCES.
"""
from __future__ import annotations

FETCHED = '2026-11-27'
SOURCES = ['https://raw.githubusercontent.com/canonical/cloud-init/main/cloudinit/config/schemas/schema-cloud-config-v1.json '
           '(main at d8f758fcc2bd6d440b94e9baf4045959fc0df26a, 2026-11-20, after release 26.2; the keys of its top-level "properties")']

KEYS = frozenset('''
allow_public_ssh_keys ansible apk_repos apt apt_pipelining apt_reboot_if_required apt_update apt_upgrade authkey_hash
autoinstall bootcmd byobu_by_default ca-certs ca_certs chef chpasswd cloud_config_modules cloud_final_modules
cloud_init_modules create_hostname_file device_aliases disable_ec2_metadata disable_root disable_root_opts disk_setup
drivers fan final_message fqdn fs_setup groups growpart grub-dpkg grub_dpkg hostname keyboard landscape launch-index
locale locale_configfile lxd manage_etc_hosts manage_resolv_conf mcollective merge_how merge_type migrate
mount_default_fields mounts no_ssh_fingerprints ntp output package_reboot_if_required package_update package_upgrade
packages password phone_home power_state prefer_fqdn_over_hostname preserve_hostname puppet random_seed reporting
resize_rootfs resolv_conf rh_subscription rpi rsyslog runcmd salt_minion snap spacewalk ssh ssh_authorized_keys
ssh_deletekeys ssh_fp_console_blacklist ssh_genkeytypes ssh_import_id ssh_key_console_blacklist ssh_keys
ssh_publish_hostkeys ssh_pwauth ssh_quiet_keygen swap system_info timezone ubuntu_advantage ubuntu_pro updates user
users vendor_data version wireguard write_files yum_repo_dir yum_repos zypper
'''.split())


def keys_of(schema: dict) -> list[str]:
    """The top-level keys of cloud-init's cloud-config schema, sorted."""
    return sorted(schema.get('properties') or {})


if __name__ == '__main__':
    import json
    import sys
    import textwrap
    with open(sys.argv[1], encoding='utf-8') as f:
        print(textwrap.fill(' '.join(keys_of(json.load(f))), 120))
