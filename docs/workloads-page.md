# The Workloads page

`/workloads` draws every container and VM of the fleet as one tree, and is where you make a new one or act on one that exists. It reads the same scans as the Infrastructure tab and the Map. It does not refresh by itself: each host says how old its reading is, and a host nobody has scanned says "not read yet" instead of looking empty.

**Built, not lab-tested.** The page and the Proxmox VE steps are built and tested against fixtures and stand-in tools. No real Proxmox VE node has run them yet. See [what is not lab-tested](#what-is-not-lab-tested).

## Reading the tree

The tree runs left to right: the fleet, then each host, then the runtimes found on it, then the workloads.

- **Runtimes:** Docker, Podman, libvirt (KVM), Incus, plain LXC and Proxmox VE. A runtime shows when the host can run it, even with nothing in it, so you can create the first one there.
- **Stacks:** the containers of one Compose project hang under one node, with how many of them run.
- **Dots:** green is running, grey is stopped or exited, red is failed, no dot is something else. The state is written on the card too.
- **Proxmox nodes:** a node has one `proxmox` branch holding its VMs and containers, named by VMID (`101 web`). Proxmox ships `lxc-ls`, so its containers are also read as plain LXC; the page hides that second copy.
- **Seen through connections:** guests that only a platform connection (a Proxmox API token, Xen Orchestra, TrueNAS, a panel) reports, and whose host is not scanned, hang under their own branch. They are read-only here: the steps need SSH to the host. A Xen Orchestra connection has its node even with no such guest, and its panel has **+ New VM** (below).
- **Managed by something else:** a container that Portainer, Komodo, Dockhand or Proxmox manages says so in its panel, with the warning that a change made here can be undone by that tool.

Click a card, or move to it and press Enter, to open its panel: what the scan read (state, image or disks, memory, mounts, networks, ports, findings) and the actions that apply.

| Keys | What they do |
| :-- | :-- |
| Up, Down | Move through the visible cards |
| Right | Unfold a folded card, or move to its first child |
| Left | Fold an open card, or move to its parent |
| Enter | Open the panel |
| `+` | New workload on a host or runtime card |

The **Filter** box keeps the cards whose name, host, runtime or state match, and their parents; the rest fade. **Fold all**, **Unfold all** and the zoom buttons change the view. A fleet of more than twelve hosts starts with the hosts folded. The folds, the filter and the selected card are in the address, so Back and a copied link work.

## Every action is a plan

Nothing on this page changes a host. An action or the create wizard builds one plan step, checks it against the last scan of the host (the same check as **Changes**), and shows the result: red items must be fixed, amber ones are warnings. **Save as a plan** stores a plan with that one step and links to it in **Changes**, where you read the report and apply it as for any plan, through the signed runner and the audit log.

From a panel:

| Runtime | Actions |
| :-- | :-- |
| Docker, Podman | Start, Stop, Restart, Update images (for a stack), Remove, Remove stack (for StorageForge-managed stacks), Capture / Adopt / Drift |
| libvirt | Start, Stop, Force off, Snapshot, Edit, Snapshots (list, Revert, Delete), Copy to another host, Remove, Capture / Adopt / Drift; runtime node lists networks and storage pools (New, Change, Remove) |
| Incus | Start, Stop, Restart, Force off, Remove, Capture / Adopt / Drift |
| LXC | Start, Stop, Restart, Force off, Snapshot, Remove (destroys the container and its root filesystem) |
| Proxmox VE | Start, Shut down, Stop, Reboot, Snapshot, Remove |

An action whose step needs more than the panel knows (a snapshot name, the fields of **Edit**) asks for them in the review. Remove steps that destroy data show a warning and ask you to type the name again. **Save as a plan** stays off until it matches.

The plan's name starts as the step's title and the time. Saving the same action twice in a minute does not fail on the clash: the second one gets `(2)`.

**+ New**, at the top of a host or runtime panel, opens a wizard built from the plan steps' own field lists, so the same form appears in **Changes**. It asks what to create, where, then the step's remaining fields in groups (resources, network, access, and first boot for a VM made from a cloud image), and ends in the same review.

## Cloud-init templates

**Cloud-init templates**, in the toolbar, lists the templates: what a new VM is given at first boot beyond its login account. [Cloud-init templates](cloud-init-templates.md) is the full reference: every field, the extra block's rules, versions and the pin, and what each system can carry. This section is how the page shows them. *Login only*, the built-in one, comes first: it is what each VM step wrote before templates, and **Copy to edit** starts a new template from it. Each template shows its newest version, what it does in one line, the systems that take it, and the saved plans that use it. **Import JSON** opens the editor with a template from a file.

The editor has plain fields in folded sections, each summary line saying what is set: the host name, users (name, groups, sudo, SSH keys from the vault or pasted), packages, time and language, files, commands (each a list of words, one per box; a pasted line is split into words for you to check), disks, the network, what to do when done, parameters, and an *extra* block of raw cloud-config for what the fields do not cover. The server checks the template when you save it and refuses what it cannot take, with the reason; refusals of the extra block are listed under it. Beside the fields, the preview shows the files a VM step would get, for each system that takes a template, with boxes to try the parameters. A value made on the host at deploy, such as the login's unknown password, is shown as what it stands for, never as a value. **Save as v2** keeps a new version; a version is never changed. **Compare…** says in sentences what differs between two versions.

A user's password or a file's contents can come from a vault secret: see [Secrets for plan steps](secrets.md#in-a-cloud-init-template). A user's card has **Password**, a list of the vault's secret names with *None* first, and a third sudo choice, *sudo with its password*, which needs one. A file's card has **Contents**: *Text, stored in the template*, or *A vault secret*, which replaces the text box with a list of the vault's names; such a file is written with mode 0600. No box takes a secret's value, and the template, the preview (`<vault secret web-admin-pw, hashed at deploy>`, `<vault secret app-token>`) and the saved JSON (`password_secret`, `content_secret`) hold its name only. The list needs `keys.view`; without it you type the secret's name. With `keys.manage`, **+ New secret in the vault…** opens the vault's secrets in another tab, and the list is read again when you come back to it.

Saving a template takes `cloudinit.edit`, and also `hosts.command` when it has commands, files, the extra block or a user whose key has sudo, since those run as root on every VM made from it.

In the wizard, a `vm-create` or `incus` step, and a `pve-vm` step from a cloud image, has a **First boot** page: the template (Login only, the default, gives the VM its login account and nothing else, as before), its version, its parameters, and a folded preview with this step's values. Saving the plan keeps the version it was saved with, so editing the template later changes no saved plan until it is saved again. On a `vm-create` or `pve-vm` step, **Make a template from this VM…** opens the editor with what the step says beyond its login (the guest agent becomes its package and start command; a Proxmox VM's network becomes DHCP) and, once saved, sets the step to it. The login account and its key stay in the step. An `incus` step has no login account, so the template's users are all its users, and its image must be a cloud variant (see [Workloads](workloads.md#compose-stacks-lxc-containers-and-incus-instances)). How a `pve-vm` step delivers it is under [Proxmox VE](#proxmox-ve). In **Changes**, the same field is a list of the templates. An `os-install` step, which the wizard does not make, takes a template in the Changes form (see [A second system beside the first](host-migration.md#a-second-system-beside-the-first)).

## Xen Orchestra

*Since 0.6.10, built, not lab-tested.* A Xen Orchestra connection's node under *Seen through connections* has **+ New VM**. It is off on a connection that only reads, and says why: turn on `create-vm` for the connection under Admin → Connections → Platform connections, and give its role `vm create` on the pool. On a connection that allows it, the wizard makes an `xo-vm` step: the VM's name, the pool (a list of the pools the connection read), the VM template's UUID, the login account and its key, whether to start it, and a **First boot** page for a cloud-init template. Saving it saves a plan, as every step here does.

Applied, the step runs in StorageForge itself, not on a host: one request to Xen Orchestra's API makes the VM from the template with its cloud config ([Making a VM on Xen Orchestra](api-connections.md#the-least-each-token-needs)). A template that names a vault secret is refused, since Xen Orchestra keeps the cloud config where anyone who may read the VM reads it. The VM keeps its cloud-init on its own config drive and depends on nothing of StorageForge.

## TrueNAS

*Since 0.6.10, built, not lab-tested.* A VM made in TrueNAS can get its first boot from StorageForge: on a scanned TrueNAS appliance, the Workloads wizard (**+ New** on the appliance) offers **Seed a TrueNAS VM with cloud-init** (`truenas-seed`), which writes a NoCloud seed into a dataset of the appliance and attaches it to the VM before the VM first starts. Where a read-only TrueNAS API connection has read the appliance (`VM_READ` via `READONLY_ADMIN`), the wizard offers its stopped, unseeded VMs and unshared datasets as choices (with a free-text fallback). Its fields are the VM's name in TrueNAS (letters and digits, which is also its host name), the dataset for the seed, the login account and its key, sudo, and a **First boot** page for a cloud-init template with its parameters, pinned when the plan is saved as on the other VM steps. The step's host is the TrueNAS host as it was scanned.

TrueNAS takes no deploys, so this step does not run in a script on the appliance. StorageForge runs it itself, over SSH as root, with the vault key bound to the appliance for deploy (bind one to root, or to an account that may run `sudo` without a password), never with the read-only API key of a TrueNAS connection. That is a root write beside the read-only key model, and the plan check says so. It changes nothing of TrueNAS's own system: it writes one file into a dataset and adds one device to the VM through TrueNAS's middleware (`midclt call vm.device.create`), both of which an upgrade keeps.

- **What the appliance needs.** `midclt`, `zfs` and `jq`, which TrueNAS has, and an image writer: `xorriso`, `genisoimage` or `mkisofs` gives an ISO seed labelled `cidata`, attached as a CD-ROM; without one, `mkfs.vfat` gives a VFAT image labelled `CIDATA` (filled with `mcopy`, or through a loop mount), attached as a raw disk. NoCloud reads either. The plan check names these, and the dry run says which it uses.
- **A dry run** reads the dataset's mount point, the SMB and NFS shares and the VM, and says which seed it would write and how it would attach it. It writes nothing.
- **An apply** writes `sf-VM-seed.iso` (or `.img`) in the dataset's folder, root's alone (mode 0600), and attaches it. It refuses a dataset an SMB or NFS share reaches (anyone who may read the share would read the seed; the plan check says so too when a TrueNAS connection has read the shares), a VM that is not stopped, a seed file that is already there and not this VM's, and an appliance with no image writer. A VM that already has its seed is left as it is. A seed that TrueNAS will not attach is removed again.
- **No secrets.** A template that names a vault secret is refused: a secret reaches a host only on the signed runner's standard input, released for that host and step, which TrueNAS does not take.
- **The audit.** The run is a deploy run of the TrueNAS host, audited as `deploy.changes`, and an apply also as `truenas.seed` with the VM, the dataset, the account and key it ran as and the sha256 of the user-data, never its text. The plan's script and playbook carry no line for the step and say so.

The VM keeps its seed in the dataset and depends on nothing of StorageForge afterwards. Leave the seed attached: cloud-init looks for it at every boot, and without it may take the VM for a new instance and run its first-boot modules again.

## Proxmox VE

Four steps (group *Proxmox VE* in **Changes**) run `qm` and `pct` on the node over SSH, so what they make is a guest of Proxmox itself and shows in the Proxmox web UI, across the cluster.

| Step | What it does |
| :-- | :-- |
| Create a Proxmox VM (`pve-vm`) | `qm create` from an ISO already on a storage of the node, or from a cloud image downloaded on the node, checked against its checksum, imported, and given a cloud-init login |
| Create a Proxmox container (`pve-ct`) | `pct create` from a template on a storage, downloaded with `pveam` when named but absent. Unprivileged by default. The root password, if you set one, comes from a vault secret on stdin and never on a command line |
| Start, stop or snapshot a Proxmox guest (`pve-action`) | `qm` or `pct` start, shutdown, stop, reboot or snapshot, for a VMID and kind |
| Remove a Proxmox guest (`pve-remove`) | `qm destroy` or `pct destroy` with `--purge`, only for a stopped guest, and only when the name you typed is the one the guest has |

What to know:

- **Root SSH.** The steps need an SSH login that is root on the node, because `qm` and `pct` write `/etc/pve`. A host scanned as an ordinary user can see its guests but not change them.
- **Choices from the node.** The scan reads the node's storages, ISOs and container templates. The wizard offers them as lists, and **Another template…** lets you type a name for `pveam` to download. With no reading, or an old one, the field is plain text and the script checks when it runs.
- **VMIDs.** Leave a VMID empty and the script asks the node for the next free one. A VMID that exists is never reused.
- **The generic steps refuse a Proxmox node.** The VM, ISO, LXC and Incus steps refuse a host that is a Proxmox VE node, in their check and again in the script (when `/etc/pve` exists), so nothing is made that Proxmox does not know about. The wizard offers only the Proxmox steps there, and none of them elsewhere. Plain LXC actions and removal refuse a Proxmox node's containers too, and point at the Proxmox steps.
- **No "managed by" warning.** `pve-action` and `pve-remove` are Proxmox's own tools, so Proxmox stays in charge and the page does not warn.
- **Ansible export.** An Ansible export of `pve-ct` with a vault password secret expects the secret's file to be on the host already: the playbook does not carry the secret. Deploy through StorageForge to have it delivered.
- **A cloud-init template on a Proxmox VM.** A `pve-vm` step from a cloud image can name a [cloud-init template](cloud-init-templates.md) (`cloudinit`, its parameters in `cloudinit_values`), pinned to its version when the plan is saved. When a storage of the node has *Snippets* in its content, the script writes the rendered user-data, and the network-config when the template sets a network, there as `sf-VMID-NAME-user.yaml` and `sf-VMID-NAME-net.yaml` (mode 0600), and sets them with `qm set --cicustom`. That replaces the user-data Proxmox makes, so the snippet holds the login Proxmox would give the step's user (the image's default user under that name, with the key), then the template's own users and fields. The step's `qm set` options of before are still set. `snippet_storage` chooses the storage when several hold snippets, and the plan check names the files. A snippet already there is a conflict, and a run that fails after writing them removes them with the VM. A snippet stays on the node when the VM is removed outside StorageForge, and a VM that moves to another node needs its snippets on a storage both share.
- **Without a snippets storage.** Proxmox's own cloud-init options carry what they can of the template: the login and its key, the first card's first IPv4 and IPv6 address with their gateways, the DNS servers and search domains, and whether to upgrade packages (`--ciupgrade`, which needs Proxmox VE 8.1 or later). The plan check warns and lists every field left out (more users, packages, files, commands, time zone and the rest), and says how to add snippets to a storage. Tick `cloudinit_strict` (*Refuse rather than leave fields out*) to make that a stop in the check and a conflict in the script instead. A Proxmox VM refuses a template that names a vault secret, with the reason: Proxmox's own options take a password only on the command line, and who can read a snippet is not proven until the lab shows it. A VM from an ISO takes no template. A step without a template runs the same `qm` commands as before. The Terraform and OpenTofu export writes the step as a `proxmox_vm_qemu` of the telmate/proxmox provider, with `cicustom` and the snippets' text in a `locals` block when it has a template; the Puppet export still leaves it out ([Exports](workloads.md#exports-terraform-opentofu-and-puppet)).

## Docker engine settings

Select a Docker runtime (not Podman) and its panel lists what the engine runs with: the data directory, storage driver, log driver and options, live-restore, registry mirrors and cgroup driver, each marked "set in `daemon.json`" or "default", and how old the reading is. Only the keys this feature knows are read from `daemon.json`; anything else in the file (`hosts`, TLS paths) never reaches the index, and a secret-looking log option (`splunk-token`) or a login inside a mirror URL is masked before it is stored. A host whose `daemon.json` the scan user cannot open says "not read", not "default".

**Edit engine settings…** opens the review of a `docker-daemon` step. The fields are the data directory, whether to move the data, log driver, log size and file count, live-restore, registry mirrors, storage driver, `no-new-privileges` and `icc` (the CIS runtime settings a re-converge stages); an empty field leaves that setting as it is, and at least one must be set. The script merges only those keys into `/etc/docker/daemon.json` with python3 (jq when python3 is not there; with neither it stops with a conflict rather than edit JSON by hand), has `dockerd --validate` check the result when this Docker can, keeps the old file as `daemon.json.storageforge-STAMP` and restarts docker. A `daemon.json` that is not valid JSON is a conflict that names the file and changes nothing.

Moving the data directory stops `docker.socket` and `docker`, copies the old directory with `rsync -aHAX --numeric-ids`, writes the file only after the copy, and starts docker; it then checks that `docker info` reports the new directory. The target must be empty or absent and have room for the old data. If the copy fails, the file is untouched and docker is started on the old directory. The old directory is kept either way: remove it yourself once the containers are checked. With live-restore on the containers would outlive docker and keep running on the old folder, so a move stops each running container first. Whatever live-restore says, a move stops the running containers (the check warns, with the count); docker is started again whatever goes wrong while it is stopped. The move needs root, and the report says how many containers are running: those without a restart policy stay stopped afterwards until they are started by hand. The check also warns about a target on the system disk or a network filesystem, and refuses a target inside the old directory or the reverse, a Podman host and a snap Docker.

## Who sees it

The page needs the `workloads.view` permission, and the buttons need `plans.edit`. An account with the first and not the second can look but not change.

## What is not lab-tested

The page runs in a headless Chromium against fixture data in the test suite, and the generated scripts run against stand-in `qm`, `pct`, `pvesh` and `pveam`. Not yet run:

- An `xo-vm` step against a real Xen Orchestra: the `create_vm` request and its answer, and whether `vm create` on a pool is all the role needs (CT-13, on `sf-xcp`).
- A `truenas-seed` step on a real TrueNAS: the `vm.query` and `vm.device.create` shapes of TrueNAS 25.10, which image writer the appliance has, whether its VMs read a root-only seed, and whether a VFAT image attached as a raw disk boots like the ISO (CT-13, on `sf-truenas`).
- Any `pve-*` step on a real Proxmox VE node (`qm create`, `pct create`, `pveam` downloads, `pvesm` readings, destroy).
- A VM booted from a cloud-init template on any system ([what is not lab-tested](cloud-init-templates.md#what-is-not-lab-tested) there lists each).
- A cloud-init template on a `pve-vm` step: the snippets and `--cicustom`, the login the snippet copies from Proxmox's own user-data (still to be read with `qm cloudinit dump` on `sf-pve`), and the native options without a snippets storage (CT-13).
- The Ansible export of the Proxmox steps.
- The `docker-daemon` step on a real Docker host (the restart, `dockerd --validate`, a data move with rsync), on Docker Desktop, a snap Docker, or with `jq` and no python3.
- The page against a fleet of real size.

The KVM lab can run a Proxmox VE VM; that tier is listed in the [roadmap](../roadmap.md).
