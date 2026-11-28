# Cloud-init templates

A cloud-init template says what a new VM gets at its first boot beyond the login account its VM step names: more users, packages, files, commands, disks, the network and what to do when done. You make a template once, then name it in any VM step, on any system StorageForge makes VMs on. The controller renders the cloud-init files once, in its own Python, and each system's step only delivers them.

**Since 0.6.10: built and unit-tested, not lab-tested.** No VM has yet booted from a template in the KVM lab. That run is part of 0.7.0's lab run (CT-13 of the [0.7.0 roadmap](../roadmap-0.7.0.md)). See [What is not lab-tested](#what-is-not-lab-tested).

What is here:

- [What a template holds](#what-a-template-holds): the fields, the parameters and the extra block.
- [Login only](#login-only): the built-in template every plan made before templates uses.
- [Versions and the pin](#versions-and-the-pin): why editing a template never changes a saved plan.
- [Where a template goes](#where-a-template-goes): libvirt, Proxmox VE, Incus, the OS install, host migration, Xen Orchestra and TrueNAS, and what each can carry.
- [Secrets](#secrets): a password or a file's contents from the vault, by name.
- [Checks](#checks), [Who may do what](#who-may-do-what), [Making and editing templates](#making-and-editing-templates) and [Exports](#exports).

## What a template holds

A template is a named list of plain fields, not a blank YAML page. Its body is JSON (schema 1), at most 64 KiB. Every field is checked when the template is saved, the way a plan field is: a pattern for each word, never free text where a word will do.

| Field | What it holds | Limits |
| :-- | :-- | :-- |
| `note` | One line about the template | 200 characters |
| `hostname` | A pattern, `{name}` by default, using `{name}`, `{domain}` and declared parameters. A pattern with a dot (`{name}.{domain}`) sets the full name, and the host name is its first label | RFC 1123 labels, 253 characters in all |
| `users` | Users, each with a name, a full name (`gecos`), a shell (the image's own, `/bin/bash` or `/bin/sh`), groups, sudo (`none`, `nopasswd`, or `password`, which needs `password_secret`), SSH keys and an optional password from the vault | 16 users, 16 groups and 8 keys each |
| `packages`, `package_update`, `package_upgrade` | Package names, and whether to update the package lists (on by default) and upgrade (off by default) first | 200 names |
| `timezone`, `locale` | Such as `Europe/Berlin` and `en_GB.UTF-8`, or empty for the image's own | |
| `ntp_servers` | Host names or addresses | 8 |
| `write_files` | Files, each with a path, `owner` (`user:group`), `mode` (`0644` by default), and either its text (`content`) or a vault secret (`content_secret`), and whether to append and whether to write it after the users are made (`defer`) | 32 files, 16 KiB of text each |
| `runcmd` | Commands at first boot, once | 32 commands |
| `bootcmd` | Commands on every boot, early, before the network | 32 commands |
| `mounts` | Device, mount point, filesystem and options | 16 |
| `swap` | A size and a path (`/swap.img` by default), or none | |
| `growpart` | Grow the root partition, on by default | |
| `network` | `image` (leave it to the image, the default: no network-config), `dhcp`, or `static` | 4 interfaces |
| `power_state` | `none`, `poweroff` or `reboot`, a delay in minutes and a message | 1440 minutes, 200 characters |
| `params` | Parameters filled in per VM (below) | 16 |
| `extra` | Raw cloud-config for what the fields do not cover (below) | 32 KiB |

Some rules worth knowing before you write one:

- **A command is a list of words**, never a line of shell: `["systemctl", "enable", "--now", "nginx"]`, at most 64 words of at most 1024 characters each, with no line break. The editor splits a pasted line into words for you to check. To use the shell, say so: `["sh", "-c", "..."]`.
- **User and group names** start with a letter or `_` and are at most 32 characters. A number such as `1000` is refused. A template user with the name of a step's login account is refused in that step's check; a user named `admin`, the login account's usual name, is already a warning when you save.
- **Some files are StorageForge's or cloud-init's own** and are refused: `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers`, anything under `/root/.ssh`, `/var/lib/cloud` or `/etc/cloud`, and a user's `~/.ssh/authorized_keys`. Give users keys through `users` instead. A file in `/etc/sudoers.d` with a mode other than `0440` is a warning.
- **An SSH key** is a vault key by name (`{"vault_key": "fleet"}`, its public half is used) or a pasted public key (`{"pubkey": "ssh-ed25519 AAAA... me@laptop"}`).
- **A static network** matches each card by name (`enp1s0`), by a name glob (`en*`) or by MAC address, with its addresses (with their prefix), its IPv4 and IPv6 gateways, up to 3 DNS servers and up to 6 search domains. It is written as network-config version 2. `dhcp` asks for an address on the cards named `en*` or `eth*`. Card names differ between systems (`enp1s0` on libvirt, `ens18` on Proxmox VE, `eth0` on Incus) and the MAC is not known before the VM is made, so a glob is usually the right match.
- **The text `@@SF:` and `@@ref `** cannot appear anywhere in a template or a parameter's value. They are StorageForge's own markers.

Every user a template adds is unlocked with a password nobody knows (a random string in the shape of a SHA-512 crypt hash, made on the host, or in StorageForge itself for an `xo-vm` step, where no host runs a script), unless it names a password from the vault. A locked account on Alpine, whose OpenSSH has no PAM, would refuse the user's key, so a template behaves the same on every image.

### Parameters

A parameter is a value filled in per VM: an address, a domain, a role. Each has a name (`a-z`, digits and `_`), a label, a kind, a default and whether it is required. The kinds are `text`, `number`, `path`, `label`, `hostname`, `username`, `cidr` (an address with its prefix), `ip`, and `choice` (one of up to 20 options). `name`, the VM's name, always exists. `domain` needs declaring, with a default or as required, when the host name uses it.

Parameters are filled into the host name, the paths and text of files, the network's addresses, gateways and DNS, and the mounts. They are never filled into a command or the extra block. A `{word}` that is not declared is refused at save ("Parameters: address is used in Network > en* but not declared. Declare address as a parameter?"). `${word}` in a file is a shell variable and stays as it is.

The kind is only the first check. After the values are filled, every filled field is checked again as if it had been saved that way, when the plan is saved, in the step's check, and in the renderer: a `path` parameter set to `/root/.ssh/authorized_keys`, or a mount device with a space in it, is refused there.

A VM step holds its values in `cloudinit_values`, as `NAME=VALUE` pairs joined by `&`, each value percent-encoded: `address=10.0.4.21%2F24&role=web`. The wizard shows one box per parameter and writes that line for you.

### The extra block

The extra block takes cloud-config keys the fields do not cover, such as `apt`, `snap` or `ca_certs`. It is read with PyYAML and checked in this order, and each refusal names the key and the reason:

1. At most 32 KiB of UTF-8. Its first line is `#cloud-config` or nothing. `#include`, `#cloud-config-archive`, `#!`, `#cloud-boothook`, a MIME header and a jinja header are refused: each makes cloud-init fetch, run or template something outside the renderer.
2. No YAML alias, anchor, tag or `<<` merge key.
3. No duplicate key, every key a string (an unquoted `yes:` is read as true and refused), at most 16 levels deep and 5000 nodes, and a mapping at the top.
4. No key a field of the template owns (`users`, `packages`, `write_files`, `runcmd`, `mounts`, `timezone`, `ntp`, `power_state` and the rest): put it in its field, so the preview and the comparison of versions show it.
5. No key that would replace StorageForge's login or its key, or change how cloud-init merges: `disable_root`, `ssh_pwauth`, `ssh_deletekeys`, `ssh_keys`, `ssh_genkeytypes`, `chpasswd`, `merge_how`, `merge_type`, `user` and `system_info`.
6. No `phone_home` or `reporting`. Nothing on a host calls back, and what StorageForge makes keeps working with the controller gone.
7. No password or token in the template's text: `password`, `passwd`, `hashed_passwd` and `plain_text_passwd` at any depth, `ubuntu_pro`, `ubuntu_advantage`, `landscape`, and any key whose name looks like a secret. Give the user a password from the vault instead.
8. No key that changes where cloud-init reads from: `datasource`, `datasource_list`, and the module lists.
9. No configuration management that pulls from a server: `ansible`, `puppet`, `chef`, `salt_minion` and `mcollective`. The VM would then depend on that server.
10. Any other key must be one cloud-init knows, from a list taken from cloud-init's own schema (`cloudinit_keys.py`, with the date it was fetched). An unknown key is a warning, "cloud-init would ignore it (did you mean snap?)", not a refusal, since a newer cloud-init may know it.

## Login only

*Login only* is built in and has no row of its own. It is what each VM step wrote before templates: the login account with its SSH key and nothing else, in each system's own way. A VM step with no template, and every plan saved before 0.6.10, uses it and delivers the same files as before. It cannot be edited or removed, and `login-only` cannot be used as a name. **Copy to edit** starts a new template from it.

## Versions and the pin

- **Every save writes a new version**, 1, 2, 3, and a version is never changed afterwards. **Compare…** (or `cloudinit compare NAME 2 3`) says in sentences what differs: "Packages: chrony added. Time zone is UTC in v2 and Europe/Berlin in v3."
- **A saved plan pins one version.** When a plan is checked or saved, a step's `cloudinit` field `web-base` becomes `web-base@3:` followed by a hash of that version and of the public keys of the vault keys it names. `web-base@2` picks an older version. Editing the template later changes no saved plan: the step check says "web-base has a v4 (saved 2026-11-28 by gabe): this step keeps v3", and saving the plan again is how it takes v4.
- **A rotated vault key is caught.** If a vault key the template names changes after the plan was saved, the script refuses: "a vault key named by web-base v3 changed since the plan was saved: save the plan again to use it". Saving it again takes the new key and changes the plan's hash, so it needs approving again.
- **A name that was never pinned never reaches a host.** A script made from a plan that was never saved, with a bare name, is refused: "save the plan to pin web-base".
- **Removing a template** takes it off the list, and it can no longer be chosen for a new step, by its name or by `NAME@VERSION`. Its versions stay, so every saved plan and schedule that pins one keeps working. An older version can be deleted when no saved plan names it; the newest one cannot, so a version number is never given twice.
- **Limits:** 200 templates (removed ones count too) and 100 versions each. A version is never dropped to make room: at 100 the save is refused.
- **A VM spec never carries a template.** A spec fills a step's empty fields when its plan is saved; the template is chosen per step.

## Where a template goes

The VM steps that take a template have the fields `cloudinit` (the template; empty is Login only) and `cloudinit_values`. Plans saved before these fields existed keep their hash and their "ran" mark.

| System | Step | How the files get there | More |
| :-- | :-- | :-- | :-- |
| libvirt | `vm-create` | The seed ISO beside the VM's disks, root's alone (mode 0600) | [Cloning and migrating hosts](host-migration.md#creating-vms) |
| Proxmox VE | `pve-vm` from a cloud image | `cicustom` snippets on a storage that holds snippets, or else Proxmox's own cloud-init options as far as they go | [Workloads page, Proxmox VE](workloads-page.md#proxmox-ve) |
| Incus | `incus` | The instance's `cloud-init.user-data` and `cloud-init.network-config`, given to `incus init` on its standard input | [Workloads](workloads.md#compose-stacks-lxc-containers-and-incus-instances) |
| OS install | `os-install` | The NoCloud folder inside the new root, beside the host keys, carried mounts and copied network | [A second system beside the first](host-migration.md#a-second-system-beside-the-first) |
| Host migration | `vm clone --template NAME` | A `vm-create` step, as above | [Cloning and migrating hosts](host-migration.md#creating-vms) |
| Xen Orchestra | `xo-vm` | One request through the platform connection, only when its action list allows `create-vm` | [Workloads page, Xen Orchestra](workloads-page.md#xen-orchestra), [Platform connections](api-connections.md#the-least-each-token-needs) |
| TrueNAS | `truenas-seed`, for a VM made in TrueNAS | A NoCloud seed in a dataset, attached with `midclt` over SSH as root | [Workloads page, TrueNAS](workloads-page.md#truenas) |

A VM from an installer ISO (`vm-iso`, `pve-vm` from an ISO), a plain LXC container and a Proxmox container (`pve-ct`) take no template: none of them runs cloud-init through these steps.

On every system that has a login account (all but Incus), the step's login comes first and the template's users after it. The template's packages and first-boot commands come after StorageForge's own (the guest agent, and sudo on Alpine), with duplicates removed. A vendor-data file is never delivered: in cloud-init, user-data replaces vendor-data key by key, so StorageForge puts its own additions into user-data instead.

What each system can carry:

| Field | libvirt | Proxmox, snippets | Proxmox, no snippets | Incus | OS install | Xen Orchestra | TrueNAS |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| The step's login account | yes | yes | yes | none, the step has no login | yes | yes | yes |
| Users and keys | yes | yes | the login only | yes | yes | yes | yes |
| A password or file from the vault | yes | refused | refused | refused | yes | refused | refused |
| Packages, update | yes | yes | upgrade only | yes | yes | yes | yes |
| Time zone, locale, NTP | yes | yes | no | yes | yes | yes | yes |
| Files, commands, swap, extra | yes | yes | no | yes | yes | yes | yes |
| Mounts | yes | yes | no | yes | merged with the carried ones | yes | yes |
| Growing the root partition | yes | yes | no | yes | always off | yes | yes |
| The network | yes | yes | the first card's first IPv4 and IPv6 address with their gateways, DNS servers and search domains | yes | refused with network `same` or `fixed` | yes | yes |
| When done | yes | yes | no | yes | yes | yes | yes |

Notes per system:

- **libvirt.** The seed ISO holds user-data, meta-data and, when the template sets a network, network-config. libvirt hands it to the VM when it starts; with `dynamic_ownership = 0` in `/etc/libvirt/qemu.conf` the VM may not read a seed only root can read, and the report says so. A step without a template writes the same seed as before.
- **Proxmox VE.** With a snippets storage, the files are `sf-VMID-NAME-user.yaml` and `sf-VMID-NAME-net.yaml` (mode 0600), set with `qm set --cicustom`, and `snippet_storage` chooses the storage when several hold snippets. The snippet replaces the user-data Proxmox makes, so it holds the login Proxmox would give the step's user, then the template. Without one, the plan check warns and lists every field left out; tick `cloudinit_strict` to make that a stop instead. A snippet stays on the node when the VM is removed outside StorageForge, and a VM that moves between nodes needs its snippets on a storage both share. A Login only step runs the same `qm` commands as before.
- **Incus.** The template is never on the `incus init` command line or in the report's `incus init` line. The image must carry cloud-init: an `images:` alias needs its cloud variant (`images:debian/13/cloud`), and the check refuses one that is not, since it would ignore the keys without a word. The instance's keys replace whole what a profile sets for them, and the report names each profile that does. A template applies when the instance is made.
- **OS install.** The template's mounts come first and the carried ones after them, and a mount point on both sides is refused. The root partition is never grown, since the new system shares its disk. A template user who is already an account of the host is a warning. An OS install takes rendered files of at most 56 KiB (64 KiB elsewhere).
- **Xen Orchestra.** StorageForge's first write through a platform's API, and a step that runs in StorageForge itself, not in a script on a host. A connection is read-only until `create-vm` is turned on for it. The VM keeps its cloud-init on its own config drive.
- **TrueNAS.** The step writes the seed as root over SSH with the vault key bound to the appliance for deploy, never with a TrueNAS connection's read-only key. It refuses a dataset an SMB or NFS share reaches. Leave the seed attached after first boot.

Interface names, network translation and module support differ between images. The check warns of what it knows: a custom image, whose cloud-init version is unknown; Alpine with a locale or NTP servers; and an image without netplan (Rocky, Alma, Fedora, openSUSE, Arch, Alpine), whose cloud-init translates network-config version 2 and drops what it cannot carry. That table is a first guess until the lab corrects it.

## Secrets

A template holds a vault name and never a value. A user's password names a vault secret in `password_secret`, and a file's contents can name one in `content_secret` in place of its text. The editor offers a list of the vault's secret names and has no box for a value. The template, its preview (`<vault secret web-admin-pw, hashed at deploy>`), the plan, the script, the exports and the audit hold the name only.

- **At deploy** each secret is released for that host and step as other step secrets are. A password is hashed in the controller (SHA-512 crypt, with a fresh salt), and only its hash leaves it. A file's secret goes to the host as itself and into the seed as a file of mode 0600, byte for byte the stored value.
- **A script run on its own** (downloaded, or the Ansible export) uses what `vault send-secret NAME --host HOST --step STEP` left on the host, and hashes a password there with `openssl passwd -6`, reading it from its file on standard input. Without openssl that is a conflict.
- **Where secrets are refused,** with the reason: Incus (anyone who may run `incus config show` reads an instance's cloud-init), Proxmox VE (its own options take a password only on the command line, and who can read a snippet is not proven until the lab shows it), Xen Orchestra (its config drive is readable by anyone who may read or export the VM) and TrueNAS (a secret reaches a host only on the signed runner's standard input, which TrueNAS does not take). The Terraform and OpenTofu export leaves those parts out and names the vault secret in a comment.
- **What stays.** The seed holds a password's hash and a file's contents, readable by root on the hypervisor or in the new root only, and the guest keeps its user-data in `/var/lib/cloud/instances/*/user-data.txt` (root only).
- A password's secret name follows the usual 64-character limit. Generated hashes use the reserved filename `.crypt.NAME`.

[Secrets for plan steps](secrets.md#in-a-cloud-init-template) has the rest: how a release is recorded, rotation, and policies.

## Checks

**When a template is saved:** every field, size and count above, the extra block's ten steps, and the warnings (a vault key that is not in the vault, a sudo rule a non-root user can read, a user named `admin`).

**In each VM step's check,** before anything runs:

- the template and the version it is pinned to, and whether the pin still matches;
- a newer version, or a template removed after the plan was saved: notes, the step keeps its version;
- each parameter value against its kind, and every required one given;
- the rendered user-data parses and is at most 64 KiB together with network-config, which must be network-config version 2;
- each top-level key against the list cloud-init knows (a warning);
- each vault secret is in the vault, the system allows it, and what an apply will release;
- the image notes above, the Incus image's variant, and the Proxmox snippets storage or the fields it cannot carry;
- what runs as root: "the commands at first boot of web-base run as root on the new VM", and a template user with sudo and no password whose SSH key is then root on the VM.

**In the report (a dry run) on the host:** the sha256 of each rendered file, which the preview also shows, so you can match them. When the host has `cloud-init`, the files are written to a folder only root or the running user can read, with no secret in them, and given to `cloud-init schema` (`cloud-init devel schema` on older releases). What it says is an info line and never stops the step, since the hypervisor's cloud-init is not the image's. A host without it says so.

## Who may do what

- Reading templates, comparing versions and previewing takes `plans.view`.
- Saving or removing a template takes `cloudinit.edit`, which the built-in `operator` and `admin` roles have. A custom role made before 0.6.10 does not: add it where it is wanted.
- A template with commands, files, the extra block, or a user whose SSH key has sudo also takes `hosts.command` to save. Those run as root on every VM later made from the template, by anyone.
- Using a template in a step takes `plans.edit`, and applying the plan `deploy.apply`, as for any plan.
- Saves and removes are audited from the web and from the CLI (`cloudinit.template.save`, `cloudinit.template.remove`) with the name, version and hash only, never the body.

## Making and editing templates

**On the Workloads page,** **Cloud-init templates** in the toolbar lists them and opens the editor, with a preview beside it for each system. In the create wizard, a `vm-create` step, an `incus` step, a `pve-vm` step from a cloud image and an `xo-vm` step have a **First boot** page to choose one. **Make a template from this VM…** starts one from what a filled step says beyond its login. [The Workloads page](workloads-page.md#cloud-init-templates) walks through it. In **Changes**, every step that takes a template has the same fields.

**From the CLI** ([CLI reference](cli-reference.md)):

    storageforge-index cloudinit list [--removed]
    storageforge-index cloudinit save web-base web-base.json --note "chrony added"      # JSON or YAML of the body
    storageforge-index cloudinit show web-base [--version 2] [--json]
    storageforge-index cloudinit compare web-base 2 3
    storageforge-index cloudinit render web-base@3 --for vm-create --vm web-01 --set address=10.0.4.21/24 [--out DIR]
    storageforge-index cloudinit remove web-base [--version 1]
    storageforge-index vm create --host kvm-01 --name web-01 --spec server --key fleet --set cloudinit=web-base \
        --set 'cloudinit_values=address=10.0.4.21%2F24'
    storageforge-index vm clone web-01 --host kvm-01 --template web-base

`render --for` takes `vm-create`, `os-install`, `pve-snippet`, `pve-native`, `incus`, `xo`, `truenas` or `tf-libvirt`. It prints the files a step would deliver, with the values made on the host left as markers (`@@SF:randhash:deploy@@`), and never opens the vault. `login-only` renders Login only.

**Through the API,** under `/api/cloudinit` ([API reference](api-reference.md)): the list, one template with its versions, a comparison, save (`PUT`), remove (`DELETE`), a preview (`POST /api/cloudinit/render`) and a body from a step (`POST /api/cloudinit/from-step`).

A template body, as `cloudinit save` takes it:

```json
{
  "note": "web servers on the lab network",
  "hostname": "{name}.{domain}",
  "users": [
    {"name": "deploy", "groups": ["adm"], "sudo": "nopasswd", "ssh_keys": [{"vault_key": "fleet"}]}
  ],
  "packages": ["nginx", "chrony"],
  "timezone": "Europe/Berlin",
  "write_files": [
    {"path": "/etc/motd", "content": "{name}: managed by StorageForge\n"}
  ],
  "runcmd": [["systemctl", "enable", "--now", "nginx"]],
  "swap": {"size": "2G"},
  "network": {"mode": "static", "interfaces": [
    {"match": "en*", "addresses": ["{address}"], "gateway4": "{gateway}", "dns": ["10.0.4.1"], "search": ["lab.example"]}
  ]},
  "power_state": {"mode": "reboot", "delay": 1},
  "params": [
    {"name": "domain", "kind": "hostname", "default": "lab.example"},
    {"name": "address", "label": "Address with its prefix", "kind": "cidr", "required": true},
    {"name": "gateway", "kind": "ip", "default": "10.0.4.1"}
  ]
}
```

Its user `deploy` has a key and sudo without a password, and it has a file and a command, so saving it takes `hosts.command` as well as `cloudinit.edit`.

## Exports

- **The plan's script and the Ansible export** carry the rendered files as base64 words, never as text in the Bash, so an exported plan makes the same VM. A vault secret must already be on the host: `vault send-secret` puts it there.
- **Terraform and OpenTofu** take the template from the renderer the step itself uses: in a `vm-create` step's `libvirt_cloudinit_disk`, in an `incus_instance`'s `config`, and as `cicustom` snippets for a `pve-vm` step, whose text the export holds in a `locals` block for you to put on the node. Each account gets a password nobody knows, and a secret is left out with a comment. An exported VM ignores later changes to its seed, so a new template version never replaces a running VM. [Exports](workloads.md#exports-terraform-opentofu-and-puppet) has the details.
- **Puppet** never puts cloud-init text in a command line: an Incus instance with a template gets a comment naming it.
- The `xo-vm` and `truenas-seed` steps run in StorageForge, so the script and playbook carry no line for them and say so.

## What stays when StorageForge is gone

A VM made from a template depends on nothing of StorageForge. Its seed ISO, snippets, NoCloud folder or config drive is on the VM's own system, nothing in it calls back (there is no `phone_home`), and cloud-init reads it at first boot only. Removing a template, or the controller, changes no VM already made.

## What is not lab-tested

Everything on this page is tested against fixtures and stand-in tools, and the generated scripts run in the test harness with the tools stubbed. The golden files prove that a step without a template writes the same seed bytes as before. Not yet run, and planned for 0.7.0's lab run:

- A VM booted from a template on libvirt (Debian 13 and Alpine 3.24), then scanned to show its users, packages, files, time zone, address and host name are what the template said, with the StorageForge login still working. That includes an Alpine template user with a key only logging in, and a password hashed in the controller accepted by the guest.
- Incus: a VM and a container from `images:debian/13/cloud`, and whether `incus init` reads the instance's config from its standard input on the Incus version in the lab.
- Proxmox VE: snippets and `--cicustom`, the login the snippet copies from Proxmox's own user-data (to be read with `qm cloudinit dump` on `sf-pve`), Proxmox's own options without a snippets storage, and who can read a snippet through the API with a `VM.Audit`-only token. That last answer decides whether secrets open on Proxmox.
- Xen Orchestra: the `create_vm` request and its answer, and whether `vm create` on a pool is all the role needs.
- TrueNAS: the `vm.query` and `vm.device.create` shapes of TrueNAS 25.10, which image writer the appliance has, whether its VMs read a seed only root can read, and whether a VFAT seed attached as a raw disk boots as the ISO does.
- One `os-install` run and one `vm clone --template` run with a template.
- Debian 12, Rocky 9 and Alpine 3.24 booting one template, to correct the image notes of the check.
- `cloud-init schema` in report mode on a real host.
- A Login only plan saved before 0.6.10, deployed, with the same seed bytes.
- Applying a Terraform or OpenTofu export with a template.
