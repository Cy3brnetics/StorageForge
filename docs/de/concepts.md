[English](../concepts.md) | **Deutsch** | [Français](../fr/concepts.md) | [Español](../es/concepts.md) | [Italiano](../it/concepts.md)

> **Hinweis:** Dies ist eine Übersetzung des [englischen Originals](../concepts.md) auf dem Stand von Commit `8fee5da7`. Bei Abweichungen oder Unklarheiten gilt das englische Original.

<!-- sf-translation-header-end -->

# Konzepte

## Die Bausteine

```text
           hosts (no agent)                               StorageForge
 ┌──────────────────────────────┐   ssh, key from vault   ┌─────────────────────────────────────────────┐
 │ find, findmnt, lsblk, df,    │ ◄────────────────────── │ scanner ─► index (SQLite or PostgreSQL)     │
 │ zpool, git, docker (read)    │                         │              │                              │
 │                              │                         │   design ◄───┴──► graph, topology, reports  │
 │ storageforge-run   (deploys) │ ◄── signed scripts ──── │   plans: changes · moves · shares · tasks   │
 │ storageforge-job   (jobs)    │ ── run reports ───────► │     └► check against the index              │
 └──────────────────────────────┘                         │     └► script (download) or deploy (signed) │
                                                          └─────────────────────────────────────────────┘
```

| Baustein | Was es ist | Wo es liegt |
| :--- | :--- | :--- |
| **Vault** | Private SSH-Schlüssel, verschlüsselt mit einem aus `STORAGEFORGE_VAULT_SECRET` abgeleiteten Schlüssel | `ssh_keys`, `key_bindings`, `vault_meta` |
| **Bindung** | Welcher Schlüssel und welcher Benutzer welchen Host, welches Glob-Muster oder welchen CIDR-Bereich erreicht, und wofür (`scan`, `checksum`, `deploy`) | `key_bindings` |
| **Scan** | Ein nur lesender Durchgang über einen Host: erst das Inventar, dann jede Datei auf jedem infrage kommenden Mount | `scans`, `hosts`, `mounts` |
| **Index** | Jede Datei und jeder Ordner, die die Scans gefunden haben, aktuell gehalten durch einen Abgleich jedes Scans mit dem vorherigen | `directories`, `file_records`, `file_changes` |
| **Entwurf** | Der `storageforge/v1`-Blueprint eines Hosts: was der Scan gefunden hat plus das, was nur Sie wissen (Tiers, Schutz, Exporte, Links) | `blueprints` |
| **Graph** | Hosts, Pools, Dateisysteme, Mountpoints und symbolische Links mit 3-2-1-Status, neu aufgebaut aus Index und Entwurf | `graph_nodes`, `graph_edges` |
| **Plan** | Eine geordnete Liste von Schritten auf einem oder mehreren Hosts: ein Änderungsplan, ein Verschiebeplan, die Freigaben eines Hosts oder eine Aufgabe | `change_plans`, `move_plans`, `blueprints`, `storage_tasks` |
| **Deployment** | Ein Plan, der auf seinen Hosts über `storageforge-run` ausgeführt wird; dieser führt nur von StorageForge signierte Skripte aus | `deploy_runs`, `deployed`, `jobs` |
| **Audit-Log** | Jede Verbindung, jeder Scan, jede Anmeldung, jedes Speichern eines Plans und jedes Deployment, verkettet per HMAC | `audit_log` |

## Der Ablauf

1. **Scannen.** StorageForge verbindet sich mit einem gebundenen Vault-Schlüssel und liest den Host aus. Dort wird nichts geschrieben.
2. **Ansehen.** Die Panels für Topologie, Graph, Suche und Inventar antworten aus dem Index. Sie verbinden sich nie mit einem Host.
3. **Entwerfen.** Markieren Sie Tiers, Schutz, Exporte und geplante Links in der Topologie oder im Planer und klicken Sie dann auf **Save design**. Der Entwurf übersteht erneute Scans: Die Hardware kommt aus dem Scan, Ihre Absichten bleiben erhalten.
4. **Planen.** Stellen Sie Änderungen, Verschiebungen, Freigaben oder eine Aufgabe zusammen. Jede davon wird schon beim Bearbeiten gegen den Index geprüft.
5. **Ausführen.** Laden Sie das Skript herunter und führen Sie es selbst aus, oder nutzen Sie **Deploy**. So oder so berichtet es zuerst und ändert nur dann etwas, wenn Sie es verlangen.
6. **Erneut scannen.** Der nächste Scan zeigt das Ergebnis und meldet *Drift*, wenn etwas Ausgerolltes von Hand geändert wurde.

## Die Regeln

Jede Funktion folgt denselben Regeln. Wer eine neue hinzufügt, hält sich ebenfalls daran; das [Audit](../audit-2026-10-29.md) listet die Stellen auf, die das noch nicht tun.

**Lesen**

1. **Scans lesen nur.** Ein Scan führt `find`, `findmnt`, `lsblk`, `df` und Verwandte unter `nice`/`ionice` aus. Einen Host zu ändern ist immer ein separater, ausdrücklicher Schritt.
2. **Ansichten antworten aus dem Index.** Durchsuchen, Prüfungen, Suche, die Docker- und Git-Panels sowie der Planer öffnen nie eine SSH-Verbindung. Was seit dem letzten Scan entstanden ist, erscheint nach dem nächsten.
3. **Ein fehlgeschlagener Durchgang löscht nichts.** Ein abgebrochener Datenstrom, ein SSH-Fehler oder das gleichzeitige Verschwinden von mehr als der Hälfte eines Mounts lässt den Index unverändert.

**Planen**

4. **Prüfungen vor Skripten.** Jeder Plantyp hat eine Prüfung, die ihn der Reihe nach gegen den Index durchgeht (spätere Schritte sehen, was frühere anlegen) und pro Schritt `ok`, `warn` oder `crit` zurückgibt.
5. **Ihre Absichten gehören Ihnen.** Alles, was der Scan nicht wissen kann (Tiers, Schutz, Exporte, Links, Layout), bleibt über erneute Scans und **Refresh from latest scan** hinweg erhalten.
6. **Bezeichner sind sichere Wörter.** Text in Entwürfen und Plänen darf keine Steuerzeichen und kein `< > " \`` enthalten, und Namen (Geräte, Pools, Datasets, Subvolumes) enthalten nur, was ihre Werkzeuge akzeptieren – so kann nichts Eingetipptes aus einer generierten Skriptzeile oder einer Seite ausbrechen.

**Ändern**

7. **Zuerst berichten.** Ein generiertes Skript, das ohne Optionen läuft, berichtet nur, und zwar überall mit denselben Wörtern: `ok` (bereits so), `missing` (würde geändert) und `conflict` (blockiert). Um etwas zu ändern, braucht es ein Modus-Flag:

   | Skript | Flag, das etwas ändert | Zusätzliche Sperre |
   | :--- | :--- | :--- |
   | `changes-<plan>.sh` | `--apply` | `--destructive` für Partitionieren, Formatieren und Gerät hinzufügen |
   | `shares-<host>.sh` | `--apply` | |
   | `<move plan>.sh` | `--run`, `--verify`, `--cutover`, `--install` | `--cutover` erst nach einer fehlerfreien Verifikation |
   | `task-<name>.sh` | `--run`, `--install`, `--uninstall` | |

   `--apply` bringt einen Host in den beschriebenen Zustand (konvergiert); `--run` führt eine Aktion aus (wiederholt sie).
8. **Idempotent.** Jeder Schritt sieht nach, bevor er handelt, sodass ein erneuter Lauf nach einem Fehler dort weitermacht, wo er aufgehört hat.
9. **Nichts wird gelöscht, es sei denn, Sie wählen einen löschenden Schritt.** Die Schritte, die löschen, sagen das und sind als destruktiv markiert, wo sie Daten verlieren können: sicheres Löschen und sicheres Überschreiben, ein Spiegel mit Löschen, das Ausdünnen von Snapshots in einer Aufgabe, das Verkürzen einer Aufbewahrung und die Aufbewahrung eines Backup-Schritts, die Snapshots verwirft. Alles andere behält, was es ersetzt. Gelöschtes landet im einen Papierkorb des Hosts, `.storageforge-trash/<date>/<the whole path>` auf dem lokalen Laufwerk mit dem meisten freien Platz zum Zeitpunkt des Skriptlaufs (`SF_TRASH_HOME=/somewhere` legt stattdessen einen Ort fest); eine verschobene Quelle wird zu `<name>.migrated-<date>`; ein in ein Subvolume umgewandelter Ordner hinterlässt sein Original im Papierkorb; fstab und `smb.conf` werden vor jeder Bearbeitung gesichert und wiederhergestellt, falls die Verifikation fehlschlägt.
10. **Destruktiv heißt drei Sperren.** Laufwerksaufgaben verlangen, dass das Gerät im Plan zweimal eingetippt wird, `--destructive` auf der Kommandozeile und dass das Gerät weder eingehängt, als Swap aktiv noch Teil von RAID, LVM oder LUKS ist.
11. **Jedes Skript läuft überall.** `--host [user@]host` kopiert das Skript auf diese Maschine und führt es dort mit sudo aus. Ihr SSH-Agent wird nur mit `--forward-agent` weitergereicht.

**Vertrauen**

12. **Secrets berühren die Festplatte nie im Klartext.** Schlüssel werden in gesperrten Speicher entschlüsselt und an einen kurzlebigen `ssh-agent` auf tmpfs übergeben. Passwörter für einmalige Einrichtungsschritte (Schlüsselinstallation, Scan-Zugang, Deploy-Zugang) gehen über einen askpass-Helfer an genau eine SSH-Sitzung und werden nie gespeichert oder protokolliert. *Die Ausnahme des Eigentümers, für Repository-Schlüssel:* Ein Wiederherstellungstest oder ein [Backup-Job](../backup-jobs.md#the-repository-key) hält seinen Repository-Schlüssel für restic, Borg oder Kopia – und ein Backup-Job auch seine Zugangsdaten für den Speicherdienst – in einer nur für root lesbaren Datei auf seinem Host, damit geplante Backups weiterlaufen, wenn StorageForge weg ist (Regel 16). Ein Backup-Job kann seinen Schlüssel stattdessen bei jedem Lauf freigeben lassen, sodass er nie auf dem Host liegt.
13. **Befehle auf Hosts brauchen ein frisches Passwort.** Alles, was aus der Web-Oberfläche heraus auf einem Host läuft, fragt erneut nach Ihrem Passwort, sofern Sie es nicht in den letzten 5 Minuten eingegeben haben.
14. **Alles wird auditiert.** Das Audit-Log ist nur erweiterbar und per Hash verkettet; `audit verify` findet eine bearbeitete, gelöschte oder umsortierte Zeile.
15. **Ein Name beweist nichts.** Hosts sind an ihre SSH-Host-Schlüssel und ihre Machine-ID gebunden. Eine Maschine, die einen bereits indexierten Namen beansprucht, wird abgewiesen, und ein signiertes Deployment läuft nur auf der Maschine, für die es signiert wurde.

**Unabhängigkeit**

16. **Was StorageForge anlegt, überdauert es.** StorageForge ist ein SSH-Client mit Extras, und seine Hosts hängen nicht von ihm ab. Eine Freigabe, ein Pool, ein Zeitplan, ein Job, ein Tunnel oder eine Firewall-Regel, die es eingerichtet hat, funktioniert weiter, wenn der Controller ausfällt, und auch dann noch, wenn Controller und Datenbank endgültig verschwunden sind. Deshalb ist alles, was auf einem Host landet, für sich vollständig: Ein generiertes Skript oder eine Unit bringt ihre eigenen Hilfsfunktionen mit und ruft nichts auf dem Controller auf, das sie zum Funktionieren braucht. Rückmeldungen an den Controller sind ein Extra, und ein Host, der ihn nicht erreicht, macht weiter. (Der Eigentümer, 2026-11-26.) Die einzige Ausnahme ist ein Backup-Job, dessen Repository-Schlüssel bei jedem Lauf freigegeben wird: StorageForge startet jeden seiner Läufe, daher setzen seine Backups aus, solange StorageForge nicht läuft – so vom Eigentümer gewollt und so im Schritt angegeben ([Backup-Jobs](../backup-jobs.md#released-at-each-run)).

## Statusfarben

Graph und Topologie färben jeden Knoten nach der 3-2-1-Regel:

| Farbe | Zustand | Bedeutung |
| :--- | :--- | :--- |
| 🟢 | protected | Snapshots und eine validierte Kopie außer Haus |
| 🟡 | local-only | Ein einziger Standort oder eine veraltete Kopie |
| 🔴 | broken | Defekter Link, Ziel offline, ausgefallener Pool |
| grau | unknown | Noch keine Schutzdaten |

Pools und Hosts übernehmen den schlechtesten Zustand dessen, was sie enthalten. Ein Scan kann Sync-, Snapshot- oder Backup-Richtlinien nicht sehen; ein frisch gescannter Host ist daher grau, bis sein Entwurf etwas anderes sagt.

## Begriffe auf diesen Seiten

| Begriff | Bedeutung |
| :--- | :--- |
| **Changes** (Änderungen) | Vorbereitete Änderungspläne (Ordner, btrfs, Mounts, Laufwerke). Die CLI nennt sie `plan`, weil `changes` bereits die Dateiänderungen zwischen Scans auflistet. Die API ist `/api/changes`. |
| **Moves** (Verschiebungen) | Verschiebepläne: rsync-, rsnapshot- und Git-Spiegel-Schritte zwischen Ordnern sowie Backup-Schritte in ein restic-, Borg- oder Kopia-Repository |
| **Shares** (Freigaben) | NFS- und SMB-Exporte im Entwurf eines Hosts |
| **Tasks** (Aufgaben) | Kleine, aus Bausteinen gebaute Programme, die auf einem Host laufen, von Hand oder per Timer |
| **Jobs** | Die Schritte eines Verschiebeplans nach dem Deployment, ausgeführt von `storageforge-job` über systemd-Timer |
| **Runner** | `storageforge-run`, das signierte Skripte auf einem Host verifiziert und als root ausführt |
