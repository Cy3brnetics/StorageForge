[English](../README.md) | **Deutsch** | [Français](../fr/README.md) | [Español](../es/README.md) | [Italiano](../it/README.md)

> **Hinweis:** Dies ist eine Übersetzung des [englischen Originals](../README.md) auf dem Stand von Commit `8fee5da7`. Bei Abweichungen oder Unklarheiten gilt das englische Original.

<!-- sf-translation-header-end -->

# StorageForge-Dokumentation

StorageForge erfasst, plant und ändert den Speicher einer ganzen Flotte von Linux-Maschinen von einer zentralen Stelle aus. Es indexiert jeden Host per SSH ohne Agent, zeigt das Gefundene als bearbeitbare Topologie und als Graph, prüft jeden Plan gegen diesen Index und macht aus Plänen Skripte, die erst berichten, bevor sie etwas ändern. Diese Skripte führen Sie entweder selbst aus, oder Sie rollen sie über einen signierten Runner auf jedem Host aus.

![Topologie-Ansicht](../images/topology.jpg)

> **Keine Versprechen.** Es wird wahrscheinlich funktionieren, aber es führt root-Befehle auf Ihren Maschinen und Geräten aus, kommt ohne jegliche Gewährleistung, und niemand, der daran mitgeschrieben hat, haftet, wenn es etwas kaputt macht. Halten Sie getestete Backups bereit und einen Zugang, der nicht davon abhängt, und probieren Sie es zuerst an etwas Entbehrlichem aus. Die vollständige Fassung steht am Anfang der [Projekt-README](../../README.de.md).

Der Code liegt in [`storageforge-indexer/`](../../storageforge-indexer). Dessen [README](../../storageforge-indexer/README.md) ist die Kurzfassung; diese Seiten sind die ausführliche.

## Hier anfangen

| Seite | Inhalt |
| :--- | :--- |
| [Installation und Einrichtung](install.md) | Die vollständige Anleitung: was Sie brauchen, Einstellungen, Zertifikate, der erste Admin, ein erster Host mit Lese- und Deploy-Zugang, libvirt, die Konsole, Tailscale, Alarme, Backups, Remote-Knoten, Betrieb ohne Docker, Upgrade und Entfernen |
| [Erste Schritte](getting-started.md) | Installation mit Docker oder pip, ein Konto anlegen, einen Schlüssel hinzufügen, den ersten Host scannen, die Demo ausführen |
| [Konzepte](concepts.md) | Wie die Teile zusammenspielen und welche Regeln jede Funktion befolgt |

## Alle Funktionen

Der [Funktionsleitfaden](../features/README.md) katalogisiert jede Funktion, mit ihrer Arbeitsweise und Screenshots aus dem KVM-Labor. [Was StorageForge kann](../capabilities.md) deckt dasselbe Gebiet als einen Baum ab, direkt aus dem Code abgeleitet, wobei jedes Blatt eine Fähigkeit ist; lesen Sie es, wenn Sie wissen möchten, ob es etwas gibt.

## Benutzung

| Seite | Inhalt |
| :--- | :--- |
| [Web-Oberfläche](../web-ui.md) | Die Ansichten, die Seitenpanels, Kontextmenüs und die übrigen Seiten, auf die der Kopfbereich verlinkt, darunter [Workloads](../workloads-page.md) |
| [Planer](../planner.md) | Das Entwurfswerkzeug unter `/planner`: Geräte, Mounts, Links, RAID, Schutz, Export |
| [Scannen und Suchen](../scanning-and-search.md) | Was ein Scan liest, Schutzgrenzen, inkrementeller Abgleich, Lesezugriff, Erkennung von Git und Docker, Suchmuster |
| [Pläne und Skripte](../plans-and-scripts.md) | Vorbereitete Änderungen, Datenverschiebungen, NFS-/SMB-Freigaben und aus Bausteinen gebaute Storage-Aufgaben sowie die Skripte, die daraus entstehen |
| [Backup-Jobs](../backup-jobs.md) | Snapshots eines Ordners in einem restic-, Borg- oder Kopia-Repository (ein Ordner auf dem Host, ein anderer StorageForge-Host oder ein Speicherdienst mit Zugangsdaten aus dem Vault), Aufbewahrung als Löschen, der Repository-Schlüssel entweder auf dem Host gehalten oder bei jedem Lauf freigegeben, Snapshots, Durchsuchen und Wiederherstellen, von Hand eingerichtete Backups finden, importieren und übernehmen sowie Wiederherstellungstests. Gebaut, nicht im Labor getestet |
| [Die Workloads-Seite](../workloads-page.md) | Jeder Container und jede VM als ein Baum, wie man ihn liest, Aktionen und der Erstellungsassistent als Pläne sowie die Schritte für Proxmox VE. Gebaut, nicht im Labor getestet |
| [Cloud-init-Vorlagen](../cloud-init-templates.md) | Was eine neue VM beim ersten Start über ihr Anmeldekonto hinaus bekommt (Benutzer, Pakete, Dateien, Befehle, das Netzwerk), einmal angelegt und in einem VM-Schritt auf libvirt, Proxmox VE, Incus, der OS-Installation, Xen Orchestra oder TrueNAS benannt: die Felder, Versionen und das Pinnen, was jedes System unterstützt, Secrets aus dem Vault und die Prüfungen. Gebaut, nicht im Labor getestet |
| [Änderungspläne](../change-plans.md) | Wie ein Plan vom Speichern zum Anwenden gelangt (Prüfung, Bericht, Anwenden aus dem Bericht, 409 bei einem geänderten Plan) und der Schritt zur Installation einer Laufzeitumgebung |
| [Plattformanbindungen](../api-connections.md) | Proxmox VE, Backup Server und Datacenter Manager, über ihre APIs ausgelesen: die minimalen Rechte jedes Tokens, das Zurücklesen, das gepinnte Zertifikat und was eine übernommene Web-App mit einem Token anfangen kann |
| [Secrets für Planschritte](../secrets.md) | Der Secret-Speicher: Secrets anlegen, einmal anzeigen, über die Standardeingabe des Runners an einen Schritt übergeben, rotieren und entfernen, und was die Web-App daraus bekommen kann |
| [Deployments](../deployments.md) | Deploy-Zugang, der signierte Runner, ausgerollte Jobs, Alarme und Drift |
| [Remote-Knoten](../remote-nodes.md) | Hosts hinter NAT, die sich über einen abgeschotteten Tunnel einwählen |
| [Der Agent](../agent.md) | Der optionale, pro Host einschaltbare Agent: seine zwei Programme, Konten und eine sudoers-Zeile, Laufzeitumgebungen, signierte Plugins und Manifest, und was er kann und was nicht. Gebaut, nicht im Labor getestet |
| [Netzwerkdateisysteme und entfernter Speicher](../network-filesystems.md) | Ein rclone-Remote einbinden (mit rclone crypt darüber), die Protokolle des Freigabe-Assistenten jenseits von NFS und SMB (SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs, GlusterFS) und wo jedes Secret liegt. Gebaut, nicht im Labor getestet |
| [Proxmox, TrueNAS und XCP-ng](../appliances.md) | Die Anbindung an diese Plattformen und was StorageForge auf jeder davon kann |

## Betrieb

| Seite | Inhalt |
| :--- | :--- |
| [Sicherheit](../security.md) | Schlüssel-Vault, die Schlüssel-Enklave und ihr Kernel mit dem zugehörigen VEX, Audit-Log, Konten und Sitzungen, Host-Identität, Härtung der Container |
| [Ransomware-Abwehr](../ransomware-defense.md) | Das Security-Panel: Köderdateien, Aufbewahrungssperren, die hostseitige Notbremse, Quarantäne, Playbooks, Beweissicherung und was getestet ist und was nicht |
| [Betrieb](../operations.md) | Konfiguration, Backups, Zertifikate, Aufbewahrung, Logs, Upgrades, Aktualisierung von Abhängigkeiten |
| [Notfallwiederherstellung](../disaster-recovery.md) | Was Sie an einem anderen Ort aufbewahren sollten und der Neuaufbau auf einer neuen Maschine |
| [Konsole](../console.md) | Ein Terminal auf einem Host oder einer VM im Browser: SSH über LAN oder Tailscale oder die serielle Konsole einer VM, wobei jede Sitzung auditiert und optional vollständig aufgezeichnet wird |
| [VMs auf libvirt](../vms.md) | Das VM-Panel, reine Festplatten-Snapshots mit vom Gast-Agent eingefrorenen Dateisystemen, Zurücksetzen und Löschen, geplante VM-Snapshots und Backups, Ändern einer VM, libvirt-Netze und -Pools sowie das Kopieren einer VM im aktuellen Zustand auf einen anderen libvirt-Host |
| [Toolbox](../toolbox.md) | Werkzeuge aus einem signierten Katalog (WireGuard mit seiner Peer-Verwaltung, Cockpit, Uptime Kuma), als Änderungspläne auf Hosts installiert, sicherste Methode zuerst, mit Risikokennzeichnung, Überschreibungen, Entfernen unter Erhalt der Daten, Adaptern, die den Status jedes Werkzeugs auslesen, eigenen, auf Ihrer eigenen Maschine signierten Einträgen und dem, was die Signatur des Katalogs schützt und was nicht. Gebaut, nicht im Labor getestet |
| [Workloads](../workloads.md) | Compose-Stacks, LXC-Container und Incus-Instanzen mit ihren Labels und Firewall-Regeln, Image-Updates mit Rollback, VMs aus ISOs, Platzierungsempfehlungen, MAC-Adresse beim Deployment, Quadlets, Übernahme eines Workloads mit Drift, stillgelegte Stacks, extern verwaltete Workloads sowie Exporte für Terraform, OpenTofu und Puppet. Gebaut, nicht im Labor getestet |
| [Hosts klonen und migrieren](../host-migration.md) | Einen Server oder Desktop in beliebiger Richtung zwischen physischen Maschinen und VMs kopieren, zum Testen oder zur Migration. Entwurf; die Paketliste ist gebaut |
| [Zielhosts](../target-hosts.md) | Was eine gescannte oder geänderte Maschine braucht, und SSH für das Senden von Snapshots |
| [Netzwerkgeräte](../network-devices.md) | Router, Switches und Firewalls, die einheitliche Netzwerksprache, Änderungen mit Rollback auf dem Gerät, der optionale Scanner, der Management-Planer |
| [Standardisierte Firewall (DSL im MikroTik-Stil)](../standardized-firewall-mikrotik.md) | Eine Spezifikation für eine einheitliche Firewall-Sprache für jeden Host, kompiliert für jedes Backend |
| [Standardisierter Netzwerk-Stack (DSL im MikroTik-Stil)](../standardized-network-stack-mikrotik.md) | Eine Spezifikation für eine einheitliche Sprache für den gesamten Netzwerk-Stack, kompiliert für jedes Backend |
| [Infrastrukturkarte](../infrastructure-map.md) | Netze, Firewalls, lauschende Dienste, Container und VMs über alle Hosts hinweg, wer was erreichen kann, und Planung auf dieser Grundlage |
| [KVM-Labor](../kvm-lab.md) | Die Wegwerf-Test-VMs, die Teststufen und die abgedeckten Distributionen |
| [Fehlerbehebung](../troubleshooting.md) | Häufige Meldungen, ihre Ursachen und was zu tun ist |
| [CLI-Referenz](../cli-reference.md) | Jeder `storageforge-index`-Befehl |
| [API-Referenz](../api-reference.md) | Jede HTTP-Route |
| [Datenbank](../database.md) | Schema, Migrationen, wie Abfragen die Indizes nutzen |

## Protokolle und Berichte

| Seite | Inhalt |
| :--- | :--- |
| [Untersuchung zur Backend-Konsolidierung, 2026-11-26](../audit-2026-11-26-backend.md) | 107 Stellen, an denen Funktionen ihre eigene Kopie derselben Aufgabe mitbringen, jeweils von einer zweiten Person gegengelesen, und die bewusst getrennt gelassenen |
| [UI-Audit, 2026-11-04](../audit-2026-11-04-ui.md) | Wie die Bildschirme aufgebaut sind und sich verhalten, der Planer im Vergleich zu dem, was die Plattform seit seiner Entstehung gelernt hat, und 41 Befunde mit Belegen |
| [Fehlersuche, 2026-11-25](../bug-hunt-2026-11-25.md) | Die Befunde des Audits der gesamten Codebasis, die beim Schnitt von 0.6.0 noch offen waren, jeweils als bestätigt, plausibel oder unbestätigt gekennzeichnet |
| [Fehlerberichte, 2026-11-10](../bug-reports-2026-11-10.md) | Sechs Fehlerberichte und UI-Mängel, behoben in 0.5.1 |
| [Laborvalidierung, 2026-11-01](../lab-validation-2026-11-01.md) | Storage-Orchestrierung im KVM-Labor, mit Fokus auf Grenzfälle und Wiederherstellung |
| [Test-Audit, 2026-11-03](../test-audit-2026-11-03.md) | Was die Test-Suites abdeckten, die hinzugefügte Laborstufe und Funktionszuordnung und die gefundenen Fehler |
| [Testbericht, 2026-11-16](../test-report-2026-11-16.md) | Die Testblöcke, Zufallstests, Abdeckung, Lasttests auf SQLite und PostgreSQL, die gefundenen Fehler und der Absturz |
| [Audit der Ransomware-Abwehr, 2026-11-02](../audit-2026-11-02-ransomware-defense.md) | Die erste Umsetzung der Roadmap, was daran falsch war und was beim Ersetzen gefunden wurde |
| [Funktions-Audit, 2026-11-01](../audit-2026-11-01-features.md) | Code im Vergleich zur Dokumentation und im Labor ausprobiert, und wo beides nicht übereinstimmte |
| [Code-Audit, 2026-11-01](../audit-2026-11-01-code.md) | Durch Lesen des Codes gefundene Fehler und was geprüft und für in Ordnung befunden wurde |
| [Konsistenz-Audit, 2026-10-29](../audit-2026-10-29.md) | Stellen, an denen Code, README und die Regeln in [Konzepte](concepts.md) einander widersprechen, gefunden beim Schreiben dieser Seiten |
| [Deployment-Design](../../deployments-design.md) | Der ursprüngliche Entwurf für Deployments (2026-10-27) |
| [Marktüberblick](../competitive-landscape.md) | Ähnliche Werkzeuge in der Branche, die Designlinie (Flotteninventar, Plan vor Änderung, SSH ohne Agent) und Funktionsmatrix |
| [Sicherheitsaudit, 2026-10-28](../../security-audit-2026-10-28.md) | Befunde und Korrekturen |
| [Sicherheitsparameter](../../security-parm.md) | Das Bedrohungsmodell und die Härtungs-Checkliste, vom 2026-10-26 |
| [Roadmap](../../notebook/Roadmap.md) | Die Reihenfolge, in der die Befunde abgearbeitet wurden, bis 2026-11-01. Der Release-Plan ist die Roadmap weiter unten |
| [Roadmap: 0.7.0](../../roadmap-0.7.0.md) | Was als Nächstes kommt: Funktionen, die dieselbe Aufgabe erledigen, teilen sich ein Backend, in den Versionen 0.6.2 bis 0.7.0 |
| [Roadmap](../../roadmap.md) | Alles, was noch offen ist, unter 0.6.0. Die Release-Roadmap für 0.4.0 und die übrigen abgeschlossenen und überholten Roadmaps liegen im [Archiv](../../archive/roadmaps/) |
| [UI- und UX-Roadmap](../../archive/roadmaps/ui-ux-roadmap.md) | Die Details hinter den UI- und UX-Punkten der Roadmap: wie sich die Bildschirme ändern sollen, in welcher Reihenfolge, und wie der Planer mit der Plattform mitwächst |

Diese Seiten werden auch als Projekt-Wiki veröffentlicht, auf Forgejo und auf GitHub. Bearbeiten Sie sie hier, bauen Sie dann jedes Wiki und pushen Sie es: Jeder Build ersetzt das jeweilige Wiki, und ein Link, der ins Leere führt, bricht ihn ab. Links auf Dateien außerhalb von `docs/` erhalten die Adressform des Hosts, der mit `--repo-url` angegeben wird.

```bash
python3 docs/build-wiki.py --push                                    # the Forgejo wiki
python3 docs/build-wiki.py --push --remote git@github.com:Cy3brnetics/StorageForge.wiki.git \
    --repo-url https://github.com/Cy3brnetics/StorageForge          # the GitHub wiki
```

GitHub legt das Wiki eines Repositorys erst an, wenn dessen erste Seite im Browser gespeichert wurde. Öffnen Sie also vor dem ersten Push den Wiki-Tab und speichern Sie einmal eine beliebige Seite.

Die Screenshots stammen von einer lokalen Instanz mit einem gescannten Demo-Host (`nas-demo`, der Container aus `examples/demo`) und dem Beispielentwurf `atlas`.
