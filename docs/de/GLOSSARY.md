# Glossar der deutschen Übersetzung

Diese Seite hält fest, welche deutschen Begriffe die Übersetzung der StorageForge-Dokumentation verwendet (Stand: englisches Original bei Commit `8fee5da7`). Sie dient dazu, künftige Übersetzungen und Korrekturen einheitlich zu halten.

## Grundsätze

- **Anrede:** durchgehend „Sie“. Das englische Original spricht die Leserschaft direkt und im Imperativ an; das wird als höfliche Aufforderung wiedergegeben („Halten Sie Backups bereit“).
- **Unverändert bleiben:** Codeblöcke (einschließlich der englischen Kommentare darin), Befehle, Flags, Konfigurationsschlüssel, Umgebungsvariablen, Dateipfade, URLs, API-Namen, Rollen- und Berechtigungsnamen (`hosts.command`, `console.open`) und Produktnamen (StorageForge, ZFS, LVM, mdadm, Btrfs/btrfs, SMB, NFS, SSH, Proxmox VE, TrueNAS, Tailscale usw.).
- **Beschriftungen der Oberfläche** wie **Keys → Install on a host**, **Deploy → Set up…**, **Access**, **Save design** oder **Refresh from latest scan** bleiben englisch, weil die Web-Oberfläche zum Stand der Übersetzung englisch ist. Sobald die übersetzte Oberfläche (Branch `i18n-ui`) erscheint, sollten diese Stellen an deren Beschriftungen angepasst werden.
- **Skriptausgaben und Zustände** (`ok`, `missing`, `conflict`, `warn`, `crit`, `ready`, `protected`, `local-only`, `broken`, `unknown`) bleiben englisch, weil Werkzeuge und Oberfläche genau diese Wörter ausgeben.
- **Etablierte englische Fachbegriffe** werden beibehalten, wo deutschsprachige Admins sie im Alltag verwenden (Host, Snapshot, Pool, Mount, Deployment, Job, Runner, Drift, Rollback, Workload, Tunnel, Token).
- **Datumsangaben** bleiben im ISO-Format (2026-11-27), Zahlen erhalten deutsche Tausenderpunkte (4.710, 2.000).
- **Überschriften** sind übersetzt; Anker innerhalb der übersetzten Seiten zeigen auf die deutschen Überschriften (z. B. `install.md#5-ohne-docker`, `concepts.md#die-regeln`). Links auf noch nicht übersetzte Seiten zeigen auf die englischen Seiten und deren englische Anker.

## Begriffe

| Englisch | Deutsch | Anmerkung |
| :--- | :--- | :--- |
| agent | Agent | der optionale StorageForge-Agent |
| alert / alert channel | Alarm / Alarmkanal | |
| allow rule | Allow-Regel | |
| append-only | nur erweiterbar (append-only) | beim ersten Vorkommen mit englischem Begriff |
| apply | anwenden | „einen Plan anwenden“ |
| audit log | Audit-Log | |
| auth key | Auth-Key | Tailscale-Begriff |
| backup job | Backup-Job | |
| binding / bind | Bindung / binden | Schlüssel an Hosts binden |
| blueprint | Blueprint | Dateiformat `storageforge/v1` |
| brake (ransomware brake, host-side brake) | Notbremse (Ransomware-Notbremse, hostseitige Notbremse) | |
| change plan | Änderungsplan | |
| check | Prüfung / prüfen | |
| cold data | selten genutzte („kalte“) Daten | |
| controller | Controller | die zentrale StorageForge-Instanz |
| copy | Kopie | |
| cutover | Umstellung (Cutover) | Flag `--cutover` bleibt |
| decoy / decoy watcher | Köderdatei / Köder-Wächter | |
| deploy (verb) | ausrollen | |
| deploy (noun) | Deployment | |
| deploy access | Deploy-Zugang | |
| design | Entwurf | |
| destructive | destruktiv | |
| drift | Drift | |
| enclave / key enclave | Enklave / Schlüssel-Enklave | |
| fleet | Flotte | „eine ganze Flotte von Linux-Maschinen“ |
| graph | Graph | |
| guard | Schutzbedingung / Schutz | z. B. „require mounted“; „delete guard“ = Löschschutz |
| guardrails | Schutzgrenzen | |
| health (3-2-1 health) | Status / Zustand (3-2-1-Status) | |
| host | Host | |
| index / indexes | Index / Indizes | |
| intent | Absichten | was nur der Mensch weiß (Tiers, Schutz, Exporte …) |
| listener | lauschender Dienst | |
| lock (extra lock, three locks) | Sperre | |
| measure (libvirt) | vermessen | |
| mirror | Spiegel | |
| mount | Mount | Verb: einbinden / einhängen |
| move / move plan | Verschiebung / Verschiebeplan | |
| network devices | Netzwerkgeräte | |
| owner | Eigentümer | der Projektinhaber, in Regeln zitiert |
| plan step | Planschritt | |
| planner | Planer | |
| platform connections | Plattformanbindungen | |
| post-quantum key exchange | Post-Quanten-Schlüsselaustausch | |
| private network | privates Netz | |
| read-only scan access | lesender Scan-Zugang | kurz: Lesezugriff |
| release (a key) / released at each run | freigeben / bei jedem Lauf freigegeben | |
| remote node | Remote-Knoten | |
| report (script reports) | berichten / Bericht | „berichtet zuerst“ |
| report back | zurückmelden | |
| rescan | erneuter Scan / erneut scannen | |
| restore / restore test | Wiederherstellung / Wiederherstellungstest | |
| retention / retention hold | Aufbewahrung / Aufbewahrungssperre | |
| roadmap | Roadmap | |
| runtime | Laufzeitumgebung | |
| scan / scan account | Scan / Scan-Konto | Verb: scannen |
| schedule | Zeitplan | |
| secret (vault secret, session secret) | Secret (Vault-Secret, Session-Secret) | |
| share | Freigabe | NFS-/SMB-Freigabe |
| sign in | anmelden | |
| signed runner | signierter Runner | |
| snapshot send | Snapshot-Send | `zfs send` / `btrfs send` |
| stage (changes) | zusammenstellen / vorbereiten | |
| storage task / task | Storage-Aufgabe / Aufgabe | |
| tailnet | Tailnet | |
| tier | Tier | Speicherstufe |
| topology | Topologie | |
| vault | Vault | der verschlüsselte Schlüsselspeicher |
| web UI | Web-Oberfläche | |
| wizard | Assistent | |
| workload | Workload | |
