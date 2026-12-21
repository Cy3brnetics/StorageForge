# Web UI

For a guided tour of every feature, see the [feature guide](features/README.md).

The main page (`/`) has three views in the header (**Topology**, **Graph** and **Tasks**) and a rail of 11 panels on the right. Every page except `/login` needs a session; an open page clears itself and returns to the sign-in page when the session ends. A browser nobody uses for 30 minutes (**Admin → Features → Sign-out after inactivity**, 5 to 480) is signed out. Two minutes before, the page shows a warning with **Stay signed in**. Moving the mouse, typing, touching or scrolling in any tab of the browser counts as use; pages refreshing by themselves do not ([Idle sign-out](security.md#idle-sign-out)).

The header also holds the host filter, file search, the security chip, links to the [Planner](planner.md), [Network](#other-pages), [Security](#other-pages), [Workloads](workloads-page.md), [Logs](#other-pages) and [Admin](#other-pages), **Export .canvas** (in Topology and Graph, the two views it exports), the session length menu and **Sign out**. The chip says in a line where the [security posture](ransomware-defense.md) stands (*Security: nothing wrong found*, *needs a look*, *incident* or *not known*), with the reason under it, and a click opens [Security](#other-pages). Accounts that may not view security do not see it.

Which view is for what: **Topology** is where you edit what you own, **Graph** is for exploring how hosts, pools and mounts relate and where copies of files are (look here, edit in Topology), and **Tasks** builds storage tasks from blocks. Hovering a view's button says the same. The infrastructure **Map** and network **Scan** live on [`/manage`](#other-pages) (**Network** in the header).

## Topology

![Topology view](images/topology.jpg)

The topology is a schema-designer canvas built from each host's design. Each host is a frame. Each disk, pool and remote is a table whose rows are its partitions, subvolumes, datasets and mount points. Lines join rows across tables: a member partition to its pool, a mount point to the links and exports inside it, an export to the client mounting it.

- Scroll or drag the background to pan, Ctrl+scroll or pinch to zoom about the pointer, Shift+scroll to pan sideways, and − + 0 F from the keyboard. Drag a table or host frame by its heading. The Map and the Files map move the same way.
- **Fit**, **Auto-layout** (forgets saved positions) and **Collapse all** are in the toolbar, with a box finder.
- Table positions are saved with the design.
- Staged subvolumes and mounts appear as dashed boxes; other staged changes mark the box they touch. A banner offers **Review** when changes are staged.

Select a box to edit what you own: device and pool tiers, encryption notes, 3-2-1 protection on a mount point (snapshots, sync, backup target, offsite), links and exports. Hardware and layout come from the scan. To set a backup target, drag one mount point onto another, on the same host or a different one. **Save design** stores the design and rebuilds the graph.

![A selected pool](images/topology-details.jpg)

### Context menus

Right-click almost anything. The menu key and Shift+F10 open the menu on the focused box; Shift+right-click keeps the browser's own menu.

![Context menu on a mount point](images/context-menu.jpg)

| Where | Menu |
| :--- | :--- |
| Topology box | edit, show in graph, tier, protection, move from here, share this, link into this, back up or snapshot with a task, largest files, browse folders, every change that can be staged there, the changes already staged on it, copy path, device or UUID |
| Host heading | scan now, add a link or export, deploy shares, review staged changes, open in the planner |
| Graph node | details, focus, center, unpin, edit in the topology, browse folders, largest files, move from here |
| Folder in the browser | open, largest files, rename, trash, permissions, link to it, turn into a subvolume, snapshot, copy to another disk, copy path |
| Search result | show its folder, largest files there, rename, trash, permissions, copy its folder to another disk, copy path |
| Staged change, Moves step | edit, reorder, duplicate, remove (and swap source and destination for a step) |

## Graph

The view has two modes. **Files** is a map of a host's folders from the index, with lines between folders holding copies: **Browse** or **Duplicates**, size, host and **System files** filters, and an ignore list. See [the file map](features/views.md#files). **Structure** is described below.

![Graph view](images/graph.jpg)

**Structure** is a force-directed view of the same data: hosts, pools, filesystems, mount points and symlinks, coloured by 3-2-1 health (see [Concepts](concepts.md#health-colours)).

- Drag the background to pan, scroll to zoom, drag a node to pin it where you drop it. Shift-drag lets it spring back; **Show all** releases every pinned node.
- Click a node for details; double-click to focus on its neighbourhood (1–3 hops, set by **Focus**).
- **Export .canvas** writes an Obsidian JSON Canvas of the graph, or of one host when the host filter is set.

| Node | Example id | Edges |
| :--- | :--- | :--- |
| Host | `host:atlas` | `CONTAINS` pools and standalone filesystems |
| StoragePool | `pool:atlas:tank` | `CONTAINS` datasets and arrays' filesystems |
| Filesystem | `fs:atlas:tank/media` | `MOUNTED_AT` mount points, `REPLICATES_TO` sync and backup targets |
| MountPoint | `mnt:atlas:/mnt/storage_array/media` | `MOUNTED_AT` bind mounts |
| Symlink | `link:atlas:/var/media` | `SYMLINK_TO` the mount holding its target, or another link |

## Tasks

![Tasks view](images/tasks.jpg)

The block editor for [storage tasks](plans-and-scripts.md#storage-tasks). The palette on the left holds the blocks; click one to add it at the end or into the selected slot, or drag it into place. Each block shows its fields and is checked against the index while you edit; collapse it to a one-line sentence. Ctrl+Z undoes. **Script** shows the generated `task-<name>.sh`, and **Deploy** installs or runs it on the host.

## Panels

The rail on the right opens panels in the inspector: 11 of them in three groups. It is one tab stop: Up and Down move between the panels, Home and End go to the first and the last, and Enter or Space opens the one that has focus. A panel that is about one host (the Infra views, what a scan changed) has its own host picker when none is chosen, starting on the host with the most to look at, and choosing sets the page's host. A skip link at the top of the page, the first thing Tab reaches, goes to the view or to the panel. Heavy standalone workflows (**Security & Malware**, **Host Logs**, and **Keys, Users & Audit**) live on their own pages (`/security`, `/logs`, `/admin`), and the button in any panel's header (⤢) still gives that panel the whole page if needed, which the browser remembers for that panel. Hiding the panel gives the view its room back. The first panel, **Details**, describes the selection (including a host's [SSH key exchange](security.md#post-quantum-key-exchange) status) or summarises health across every host. It belongs to Topology and Graph: in Tasks it says where to go instead.

### Inspect

| Panel | What it does |
| :--- | :--- |
| **Details** | The selected box or node, or node counts, health totals and everything that needs attention |
| **Search** | Results of the header search (`/` focuses it). Selecting one focuses its mount. See [search patterns](scanning-and-search.md#search). |
| **Notify** | The notification center: every open alert in one list, critical first, then warning, then information, one row per host and kind with a count. **Acknowledge** says who is on it and removes nothing. What can be ignored can be snoozed or muted by host and kind, and is then listed under **Snoozed and muted**; a critical notification, drift and a security finding say they cannot be, and leave when resolved. **History** keeps every opening, resolving and who did what, with a search. The header of every page counts the open ones, critical first, and opens this panel. See [alerts](deployments.md#reporting-alerts-and-drift) |

![Search results](images/search.jpg)

### Plan

| Panel | What it does |
| :--- | :--- |
| **Changes** | [Staged change plans](plans-and-scripts.md#staged-changes): review, reorder, **Check**, **Bash script**, **Ansible playbook**, **Deploy** |
| **Moves** | [Move plans](plans-and-scripts.md#data-moves): steps, **Check**, **Download script**, **Deploy** |
| **Deploy** | Combined deployments and [Unified task scheduler](plans-and-scripts.md#unified-task-scheduler): [Deploy access](deployments.md) per host, deployed jobs and shares, drift, recent deploys, reporting and alert settings, plus scheduled cron jobs with server-side verification |
| **Scans** | Combined scan queue and blocked folders: queue a scan of a bound host or **Scan all hosts**, follow progress bars, and inspect/fix [unreadable folders](scanning-and-search.md#unreadable-folders-and-read-only-access) with read-only scan access |

![Changes panel after Check](images/changes.jpg)

![Moves panel](images/moves.jpg)

![Deploy panel](images/deploy.jpg)

### Estate

| Panel | What it does |
| :--- | :--- |
| **Infra** | Combined workloads, [containers and compose stacks](scanning-and-search.md#docker-and-compose-stacks), [Toolbox](toolbox.md) catalog, exposure, network, firewall and [StorageForge's own network](infrastructure-map.md#storageforges-own-network) of each host. Needs `security.view` for exposure and firewall, `map.view` for network. See [Infrastructure map](infrastructure-map.md) |
| **Git** | [Repositories](scanning-and-search.md#git-repositories) the scans found, matched across hosts by history, with **Archive to…**, bulk archiving of selected repositories, and a per-host hide list |
| **Rebuild** | Sub-tabbed host recovery and provisioning: saved host configurations and reinstall scripts ([rebuilding a host](disaster-recovery.md#rebuild-a-host-after-reinstalling-it)), second OS install, and desktop compositor profiles |
| **Cleanup** | Three sub-panels: **Duplicates** (folders with the same names, sizes and layout, and identical files from checksums; a copy on another host is listed as a possible backup and never counted as space to free; **Copies on other hosts** at the top lists the pairs kept in sync and the ones to answer, with **Keep these two in sync…** and **Not a backup of each other**), **Cold data** (newest file older than a cutoff, with **Move…**), and **Trends & changes** (capacity over time and what the last scan changed). The last one chosen is kept |

![Cleanup panel](images/cleanup.jpg)

## Other pages

| Page | What it is |
| :--- | :--- |
| `/planner` | The [storage design tool](planner.md): devices, mounts, links, RAID, protection and export. **Planner** in the header. Its rail, like `/manage`'s, leads to the main page's **Changes**, **Moves** and **Schedule** |
| `/manage` | The [management planner](network-devices.md#the-management-planner), **Network** in the header. **Fleet** is every host and device and how it stands; **Devices** are routers, switches and firewalls (each card showing its [SSH key exchange](security.md#post-quantum-key-exchange) status); **Compose** writes the one network language, shows what each target makes of it, and **Stage in Changes** turns a Linux host's rules into steps there, or **Check** reports on a device before **Apply**; **Changes** is what was reported, applied, confirmed and rolled back; **Traffic** is interface counters over time; **Map** (`/manage#/map`) draws the [infrastructure map](infrastructure-map.md#on-the-map) (presets, layer toggles, grouping, filtering, what-changed history, exports, what-if analysis, saved designs and keyboard navigation; needs `map.view`, with firewall/exposure needing `security.view`); **Scan** (`/manage#/scan`) shows the opt-in [network scanner](network-devices.md#the-network-scanner) results; and the **WinBox** network stack view (`/manage#/winbox/<section>`) inspects and edits firewall, interfaces, routing and related sections per target |
| `/security` | Security & Threat Center (**Security** in the header): combines [ransomware defense](ransomware-defense.md) posture, live threat detection, [ClamAV](scanning-and-search.md#clamav) malware detection and quarantine, WORM holds, retention, access control, firewall, fencing, playbooks, timeline and compliance |
| `/workloads` | [Workloads](workloads-page.md) (**Workloads** in the header, between Security and Logs): every container and VM the scans read as a left-to-right tree of fleet, host, runtime and workload, pannable and zoomable, with a filter, fold state kept in the address, arrow-key navigation, and a side panel with what was read, its age, findings and the actions that apply. Guests seen only through a connection hang under their own branch and are read-only. Every action, and the **+ New** wizard, ends in a checked change plan. Built, not lab-tested |
| `/logs` | Host Logs & Monitoring (**Logs** in the header): anomaly monitoring, time range selector, hourly level bar chart, searchable journal lines, CSV export, collection status, [alert rules](deployments.md#reporting-alerts-and-drift) and netconsole sources |
| `/admin` | Administration & Vault (**Admin** in the header): SSH keys and host bindings, enclave, host agent, SSH certificate authority, vault secrets, platform API connections, the SSH key exchange policy and the [crypto inventory](security.md#crypto-inventory) (under Controller maintenance), the people who have used it, roles and the groups that give them, tamper-evident audit chain verification and backups |
| `/search` | File search on a page of its own, with a host picker |
| `/authelia/` | The sign-in service's portal, where people sign in and register a second factor; `/login` sends a browser there |

The planner, `/manage` and `/search` show the same security chip as the main page, with the links between the pages and **Sign out**: in the planner's page header and rail, in `/manage`'s rail and in the search page's header.

## Keyboard

| Key | What it does |
| :--- | :--- |
| `/` | Focus the file search. Not while typing in a field, not with a dialog open, and not with Ctrl, Alt or Meta held, so a path or a password with a slash in it arrives whole |
| `\` | Show or hide the rail's panel, under the same rules |
| Up, Down, Home, End | In the rail of panels: move between the panels, and Enter or Space opens one |
| Esc | Clear the graph focus or the file map's selection, unless a field or dialog has the key. In a dialog it closes the dialog; the share wizard asks first when something was changed |
| Menu, Shift+F10 | Open the context menu on the focused box or block, except in a text field, which keeps the browser's own |
| Ctrl or Cmd+Z, with Shift to redo | Undo in the Tasks editor |
| `+` `=` `-` `0` `f` | On the topology canvas: zoom in, zoom out, back to 100%, fit. Enter or Space selects a focused row, Esc clears the selection |
| Arrows, Home, End, Esc | In an open context menu |
| Left and Right arrows | On the panel's resize grip |
| Ctrl or Cmd+K | The command palette: type to filter, arrows to move, Enter to run, Esc to close. It lists the shortcuts and a *Go to* entry for every view and panel your account may open. Works from inside a field |
| `?` | The list of shortcuts, from the same registry |

## Git Inspector

**▾ Inspect** on a repository in the **Git** panel opens a drawer along the bottom of the page with **Status**, **Sync**, **Commits** and **Changelog** tabs. See [Git](features/discovery.md#git).

## Deep links

Every place in the main page is in its URL: `/#/<view>/<panel>?host=<name>`, for example `/#/graph/changes?host=nas-02`. `<view>` is `topo`, `graph` or `tasks`. Copy the address from one browser and it opens on the same view, panel and host in another, and **Back** and **Forward** go where you were: each view, panel and host you choose is a step in the history. A link inside the page changes the hash and does not reload it. The planner's **In StorageForge** links use this to open a host's Changes, Moves, Deploy, Docker, Git, Cleanup or Access panel. The old form, `#host=<name>&tab=<panel>`, still works and is rewritten as the new one. `<panel>` is one of `details`, `search`, `changes`, `moves`, `schedule`, `deploy`, `docker`, `infra`, `git`, `rebuild`, `copies` (Cleanup), `malware`, `access`, `security`, `jobs` (Scans), `keys`, `hostlogs` (Logs) or `audit`.

The map and network scanner live on `/manage`: `/manage#/map?mode=security` (or `layers=network,firewall` when no preset fits, and `filter=`), `/manage#/scan`, and `/manage#/winbox/<section>?host=<name>`. Old main-page links (`/#/map`, `/#/scan`, `#view=map&layers=…&mode=…`, `#view=scan`) redirect to `/manage#/map` or `/manage#/scan`, carrying `mode`, `layers`, `filter` and `host`. Security's sub-panel is `sec=`, as in `/#/topo/security?host=nas-02&sec=firewall`.

The planner keeps its place the same way, `/planner#/devices?host=nas-02` (the old `#devices@nas-02` still opens), and so does `/manage`, `/manage#/compose`, `/manage#/devices?device=gw` (with the old `#device=gw`), `/manage#/map`, `/manage#/scan` and `/manage#/winbox/<section>`.

## Unsaved work

Compose's text, the steps staged on the map, change plans and the planner's designs are kept in this browser as you work, for your account only, so a reload does not lose them. A design edited in Topology, a task and a move plan are not kept anywhere until you save them: the page asks before it closes with one of them unsaved, and if your session ends first, the sign-in page says which work was kept and which could not be. **Load what it runs** in Compose asks before it replaces text you wrote.

## Confirming it is you before host commands

Anything that runs a command on a host from the web UI (key install, scan access, deploy access, deploys, job runs and cutovers, restores) asks you to [confirm it is you](security.md#re-confirmation), with a code from your authenticator app or your security key, unless you did in the last 5 minutes. Read-only job actions (dry run, log, list snapshots) do not. The question is the same dialog on every page: on the planner and `/manage` it opens in place, and the change goes on once the sign-in service takes the code or the key. A command to a host that has not been seen before first shows its SSH key to compare with the machine's own, and nothing is sent until you say they match.

## Preferences

**Preferences**, in the user menu, the header and the palette, sets the theme (system, light or dark), the density (comfortable or compact) and reduced motion. They are kept in this browser for your account only, and nothing is sent to the server. The planner's own theme button still overrides the theme on that page.

## Your own name and logo

The web UI is white label: once installed it shows no product name. Give it the name of your lab or company, and a logo and a browser tab icon if you like, and every page shows those instead.

- **Where**: **Preferences → Name and logo**, for an account whose role has `settings.manage` (admins have it). The name is at most 64 characters. The logo and the tab icon are SVG or PNG files, at most 256 KiB and 64 KiB; a PNG may be at most 4096 pixels on a side.
- **At first setup**: `storageforge-index site init --name home --display-name "Acme Lab" --logo logo.svg --favicon icon.png`. All three are optional.
- **Where it shows**: the browser tab title (*Workloads · Acme Lab*), the top of the sidebar, the sign-in and account pages, and the title of each alert sent to ntfy, Gotify, a webhook, PagerDuty or SMS (*Disk failing · Acme Lab*; an SMS without a sender number of its own is sent from the name).
- **With no name**: there is no placeholder. The brand slot is left out, the page links move up into its place, and a tab title is the page's name alone. With no logo there is no image, and the tab icon is a plain grey square.
- **Who can see it**: the name and the two image URLs are public, since the sign-in page shows them (`GET /api/branding`). Nothing else about the install is.
- **Safe images**: an SVG is read and written out again with only shapes, paints and gradients: scripts, styles, event handlers, links out of the file and embedded documents are dropped, and a file with a DOCTYPE or entities is refused. Both images are served with a Content-Security-Policy that runs and loads nothing, so even a logo opened on its own is inert.
- **Clearing it**: empty the name, or tick **Remove it** under the logo or icon, and save. Changes are in the audit log as `settings.branding`.

The About dialog (Preferences → About this app, or the palette) shows the version, the Apache licence and the third-party licences in the app itself, without the product name. Commands, program and account names on hosts (`storageforge-index`, `storageforge-agentctl`, `storageforge-deploy`), paths, environment variables and these docs keep the name.

## Feature switches

Turn off the parts of the web UI nobody on this server uses. The switches are for every account, not per person.

**Where.** **Admin → Features** (also in the command palette), for an account whose role has `settings.manage` (admins have it). The installer asks the same question (`install.sh --features`), and so does `storageforge-index features`.

**How.** It works like a plan, in three steps:

1. Tick or untick the switches. A feature that needs another follows it: untick Moves and Backup jobs goes off with it, tick Toolbox and Workloads comes on with it. The page says so as it happens.
2. **Review the changes** lists what goes off and what comes back. Anything that still runs on the hosts by itself is listed too, and stops you until it is paused or switched off.
3. **Confirm** saves it. It asks you to [confirm it is you](security.md#re-confirmation) with a code from your authenticator app or your security key, unless you did in the last 5 minutes. The page then loads again, and so does every other page you open after it.

| Feature | What it covers | Needs |
| :--- | :--- | :--- |
| Backup jobs | Backup and snapshot jobs found or made on hosts, and the controller's starts of backup jobs whose key is released at each run | Moves |
| Moves | Move plans and the jobs deployed from them, and the Moves tab and link | |
| Schedule | The scheduler and its Schedule panel and link | |
| Planner | The `/planner` page and what only it uses: saved design versions, offsite, activity, staged changes. Topology still reads designs | |
| Workloads | The `/workloads` page and the Workloads view of the Infra panel | |
| Toolbox | The Toolbox view and its catalog | Workloads |
| Network devices | The `/manage` page (map, dashboard, workbench), device polling, the network dashboard's samples and the network scan | |
| Storage network | The overlay network's view, and its access rules | |
| Host logs | The `/logs` page, the Datacenter's log card, the links to logs, and the pickup of host logs by scans, the agent, netconsole and pstore | |
| Agent | The agent's section of Admin, the controller's checks of agents, and the pickup of what agents send | |

**Always on:** Topology, Datacenter, hosts and scans, search, deployments, notifications, Security, Admin with keys and vault, and the sign-in. Security stays on because its ransomware defence and emergency actions must not be one tick box away from being switched off.

**What "off" means:**

- **Hidden:** its pages, sidebar links, tabs, panels, buttons and command palette entries are left out. The server marks each page with `<html data-off="…">`, and `/api/me` gives `features_off`.
- **Refused:** its API answers `409` with `{"turned_off": true, "feature": "moves"}`, and its pages answer `404`. This is checked after the permission check: a role that may not use a route still gets its `403`, and someone not signed in gets `401`. A switch only ever refuses more, never less.
- **Stopped:** the controller's background work for it does not run (device polling, network scans, backup job starts, agent checks, host log pickup).
- **Kept:** nothing is deleted. Turned on again, it shows its data as it was.

**What has to stop first.** A switch can't be turned off while something of it still runs on the hosts by itself, since the server could not stop that:

- Backup jobs: no deployed backup or snapshot job may be running unpaused.
- Moves: no deployed move job may be running unpaused.
- Schedule: every schedule must be paused.
- Agent: the agent must be off on every host.

The review lists what is left, with how many.

**Saved where.** In the `settings` table, key `features`, as the names that are off. A feature added in a later version is therefore on until someone turns it off. Until it is first saved, `STORAGEFORGE_FEATURES` in `.env` holds the default: the names that are on, separated by commas, or `all` or `none`. The installer writes it.

**Audit.** Every change, from the web UI or the command line, is in the audit log as `settings.features`. A refused change is recorded too, with the reason.

**From the command line:**

```bash
storageforge-index features                      # each feature, on or off, and what it needs
storageforge-index features off planner network  # hidden, refused and not run; data kept
storageforge-index features on network
storageforge-index features set backups,moves,hostlogs   # exactly these on, the rest off (or all, or none)
```

## First run

On an install with no hosts yet, the main page shows a checklist: enrol a host, run the first scan, set up a backup alert. Each item opens the panel that does it and says *Done* or *To do*. It goes away when you dismiss it (remembered for your account) or when every item is done.

## Long lists and small screens

A list that shows only its first rows says how many it leaves out and has a **Show N more** button that opens the rest in place and reads **Show fewer** after; it works from the keyboard and is announced to screen readers. Health dots and status words carry a shape or a sign (✓, !, ✕) as well as a colour. At 1000 pixels wide and below, Planner, Manage, Session and Preferences fold behind a **More** button in the header.

