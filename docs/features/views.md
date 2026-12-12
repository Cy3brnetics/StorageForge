# Views

The main page has three views in the header and a rail of panels on the right. The [Datacenter](#datacenter) page is the other way in: the whole estate on one page. **Host** filters them all to one machine. The [Tasks view](planning.md#storage-tasks) is covered under Planning.

Full detail: [Web UI](../web-ui.md).

## Topology

An editable schema-style canvas of each host's design. A host is a frame, each disk, pool and remote is a table, and rows are its partitions, subvolumes, datasets and mount points. Lines join member partitions to pools, mount points to links and exports, and exports to the clients that mount them.

![Topology filtered to sf-ubuntu](../images/features/topology-host.jpg)

- **Moving around:** scroll or drag the background to pan, Ctrl+scroll or pinch to zoom, − + 0 F from the keyboard, drag a table or frame by its heading. The Map and the Files map move the same way. The toolbar has **Fit**, **Auto-layout**, **Collapse all** and a box finder.
- **What you can edit:** tiers, encryption notes, 3-2-1 protection, links and exports. Hardware comes from the scan. Drag one mount point onto another to set a backup target. **Save design** stores it and rebuilds the graph.
- **Staged work:** staged subvolumes and mounts show as dashed boxes, and a banner offers **Review**.

Select a box and **Details** shows what it is and what you can do with it:

![A selected mount point](../images/features/topology-selected.jpg)

Right-click almost anything, or use the menu key or Shift+F10 on the focused box. The menu holds every change that can be staged there, so it is the quickest way to start a plan. Shift+right-click keeps the browser's menu.

![Context menu on a mount point](../images/features/topology-context-menu.jpg)

**Shares** on the toolbar lists every share on the hosts in view. Selecting an export shows its clients, what each deploy will install and its script:

![A selected share and its deployment](../images/features/topology-shares.jpg)

## Graph

The **Graph** view has two modes, **Files** and **Structure**.

### Files

A map of the folders on a host, built from the index, with lines between folders that hold copies of the same files. **Browse** opens any folder. **Duplicates** shows only folders that hold copies. Size, host and **System files** filters narrow it, and an ignore list leaves paths out.

![File map of sf-fedora](../images/features/graph-files.jpg)

Tick cards to compare them, and the side panel lists the files and stages **move to trash** into a [change plan](planning.md#change-plans). Space is counted per host, because a copy on another host is more likely a backup than waste: such a copy is marked **possible backup**, is counted apart as "also on another host", and gets no **Trash** button here (see [the two classes](../scanning-and-search.md#copies-on-the-same-host-and-copies-on-another-host)). A trash is checked against what is already staged, and one that would take the last copy of something is not staged. The index has no inode numbers, so hard links count as copies.

### Structure

A force-directed graph of hosts, pools, filesystems, mount points and symlinks, coloured by 3-2-1 health.

![Structure graph](../images/features/graph-structure.jpg)

Drag the background to pan and a node to pin it. Shift-drag lets it spring back, and **Show all** releases every pin. Double-click focuses a node's neighbourhood, 1 to 3 hops as set by **Focus**.

| Colour | State | Meaning |
| :--- | :--- | :--- |
| Green | protected | Snapshots and a validated offsite copy |
| Yellow | local-only | A single site, or a stale copy |
| Red | broken | Broken link, offline target, failed pool |
| Grey | unknown | No protection data yet |

A scan can't see backup policy, so a newly scanned host is grey until its design or a deployed job says otherwise.

## Details

With nothing selected, the **Details** panel summarises the fleet: node counts, health totals and everything that needs attention. Each line selects the node it names.

![Details panel](../images/features/panel-details.jpg)

## Canvas export

**Export .canvas** writes an Obsidian JSON Canvas of the graph, or of one host when the filter is set. CLI: `storageforge-index graph canvas`.

## Reports

`storageforge-index export-markdown` writes an architecture report for indexed hosts, and `report` writes one from saved payloads with no index needed. Later sections are built from the same functions the API uses, so the report and the web UI agree. There is no web button for either.

## Datacenter

**Datacenter** in the sidebar (`/datacenter`, or Ctrl+K → *Go to Datacenter*) shows the whole estate on one page, read from the index. It needs `hosts.view`. Each section loads on its own, so a section that fails or that your account may not read says so and the rest still show.

- **Fleet:** hosts in total, online, offline (the last scan could not reach it), stale (no scan for 7 days, or never scanned), pools and how many are degraded, disks and their S.M.A.R.T. warnings, and open alerts, which link to Notifications.
- **Storage & data:** used and free space across the fleet, 3-2-1 protection counted per mount point (the same states as the [Structure graph](#structure)), the largest filesystems, the fastest-growing ones over the last 30 days of readings with when each fills up, and every pool with its layout and state.
- **Hardware:** one row per host: status, OS, disks with their models, raw capacity, S.M.A.R.T. (only where the health collector runs, otherwise *not collected*), the hottest disk, use and last scan. Every column header is a button that sorts the table, and the column says which way it is sorted. CPU and memory are not part of a scan yet, so they are not shown.
- **Jobs:** backup jobs, how many are failing or paused (`deploy.view`), and what is running, what failed lately and the latest scans, deploys, task and schedule runs (`logs.view`), with links to Scans, Deploy and Schedule.
- **Logs:** the latest errors in the hosts' collected journals (`hostlogs.view`), each linking to [Host logs](../web-ui.md) filtered to it.
- **Locations & notes:** machines grouped by site and room, sorted by rack and rack unit, each with a free-text note. These are typed here, not found by a scan. **Set location** or **Edit** opens a dialog for site, room, rack, rack unit (1–99) and the note, and needs `map.edit`, as the map's annotations do. Each change goes in the audit log as `datacenter.location`, with the note's length but not its text. Retiring a host removes its location. They are in the table `host_locations` (migration 97) and are backed up with the other things people type.

**Landing page:** Preferences → **Landing page** → **Datacenter overview** makes it the page you land on when you sign in or open StorageForge in a new tab. The topology map stays the default. Following the **Topology** link still opens the map. The choice is kept per account in this browser, as the other preferences are.

The page is translatable (`dc.*` keys in `static/locales/en.json`, see [Translating](../translating.md)) and works at narrow widths: tables scroll inside their card.

## Deep links

The main page keeps its place in its address, for example `/#/graph/changes?host=nas-02`, and still reads the older `#host=<name>&tab=<panel>`. The planner's **In StorageForge** links use this. See [deep links](../web-ui.md#deep-links).
