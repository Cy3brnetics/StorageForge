[English](README.md) | **Deutsch** | [Français](README.fr.md) | [Español](README.es.md) | [Italiano](README.it.md)

> **Hinweis:** Dies ist eine Übersetzung des [englischen Originals](README.md) auf dem Stand vom 12. Dezember 2026. Bei Abweichungen oder Unklarheiten gilt das englische Original.

<!-- sf-translation-header-end -->

# StorageForge

**Vier Branches, eine Codebasis.** Jeder Branch ist `main` plus die Funktionen in seiner Zeile:

| Branch | Was anders ist | Stand |
| :--- | :--- | :--- |
| [`main`](https://github.com/Cy3brnetics/StorageForge/tree/main) | Die Basis: Speicher, Netzwerk, Backups, Workloads und Sicherheit. Alles darunter baut darauf auf. | Weitgehend stabil |
| [`mcp`](https://github.com/Cy3brnetics/StorageForge/tree/mcp) | Dazu ein [MCP-Server](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): KI-Assistenten und andere MCP-Clients können den Index lesen, Scans anfordern und Plan-Skripte erhalten, die nur berichten. Auf einem Host ändern sie nichts. | Gebaut und mit Unit-Tests geprüft |
| [`proxy`](https://github.com/Cy3brnetics/StorageForge/tree/proxy) | Dazu SF Edge (auch SFProxy genannt): Dienste aus Ihren lokalen Netzen über einen Exit-Knoten veröffentlichen, den Sie unter Ihren eigenen Hosts auswählen, mit Zugriffsregeln, die standardmäßig alles verweigern, Anmeldung über Authelia, Filterung von Anfragen und einer Karte, wer von wo verbindet. | Alle Phasen gebaut und mit Unit-Tests geprüft, noch nicht im Labor getestet; [Überblick](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/edge.md), [die Spezifikation](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
| [`mcp-proxy`](https://github.com/Cy3brnetics/StorageForge/tree/mcp-proxy) | Beides: der MCP-Server und SF Edge. | Folgt `mcp` und `proxy` |

Unsicher? Nehmen Sie `main` oder das neueste Release. Der [Installer](#installation) nimmt `--branch mcp`, `proxy` oder `mcp-proxy`.

**Die selbst gehostete Control Plane für Homelabs und kleine Unternehmen.** Sehen, planen und ändern Sie Ihre Linux-Server von einer zentralen Stelle aus: ihren Speicher, ihr Netzwerk, ihre Backups und Workloads – mit einem Controller, der auf Ihrer eigenen Hardware läuft.

StorageForge verbindet sich per SSH mit Ihren Maschinen, führt einen Index dessen, was jede enthält, und macht aus jeder Änderung einen Plan, den Sie lesen, bevor er läuft: Freigaben, Pools, Backups, Firewall-Regeln, WireGuard-Netze, Container und VMs. Auf einem Host muss nichts installiert werden, um ihn zu scannen. Was StorageForge einrichtet, gehört dem Host: Es läuft weiter, wenn der Controller abgeschaltet ist, und funktioniert auch dann noch, wenn der Controller endgültig verschwunden ist.

![Topologie-Ansicht](docs/images/topology.jpg)

## Auf einen Blick

**So funktioniert es**

1. **Scannen.** Es verbindet sich per SSH mit Ihren Linux-Hosts und liest mit gewöhnlichen Befehlen, was dort vorhanden ist. Um einen Host zu scannen, wird darauf nichts installiert.
2. **Sehen.** Alles landet in einem durchsuchbaren Index: Dateien, Festplatten, Pools, Freigaben, Backups, Netze, Container und VMs, als Karte dargestellt.
3. **Planen.** Jede Änderung ist ein Plan, geprüft gegen diesen Index, den Sie lesen, bevor irgendetwas läuft.
4. **Anwenden.** Aus dem Plan wird ein Skript, das auf dem Host läuft und nur berichtet, bis Sie ihm sagen, dass es handeln soll. Was es einrichtet, ist gewöhnliche Konfiguration, die ohne StorageForge weiterläuft.

**Was es ersetzen kann**

In vielen Homelabs und kleinen Umgebungen kann StorageForge an die Stelle treten von:

- der Wiki-Seite, Tabelle oder handgezeichneten Skizze, welche Festplatte, Freigabe und welches Backup wo liegt;
- handgeschriebenen `rsync`- und Cron-Backup-Skripten und den Prüfungen, die niemand dafür geschrieben hat;
- dem Anmelden auf jedem Server, um eine Datei, einen doppelten Ordner oder die Ursache einer vollen Festplatte zu finden;
- dem Bearbeiten von `/etc/exports`, `smb.conf` und `/etc/fstab` von Hand oder einer eigenen Weboberfläche auf jedem Server für dessen Speicher und Freigaben;
- Firewall-Skripten pro Host und WireGuard-Konfigurationsdateien, die von Hand abgeglichen werden;
- einem Flickenteppich aus Skripten, die bei vollen Festplatten, ausfallenden Laufwerken und fehlgeschlagenen Jobs alarmieren;
- je einem eigenen Dashboard für Docker, Podman, libvirt, Incus und Proxmox VE, nur um zu sehen, was wo läuft.

Die Werkzeuge darunter ersetzt es nicht. Es steuert sie: NFS, Samba, systemd, nftables, WireGuard, restic, Borg, ZFS, btrfs und die übrigen erledigen weiterhin die Arbeit.

## Wofür es steht

**Freiheit und Kontrolle über Ihre eigenen Rechner und Daten.** Das ist das Ziel jedes Projekts desselben Autors, und daraus folgt das Hauptziel von StorageForge: so universell wie möglich zu sein und an kein einzelnes System gebunden. Es arbeitet mit dem, was Sie schon betreiben: Linux-Distributionen (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), Dateisysteme und Volume-Manager (btrfs, ZFS, LVM, mdadm, LUKS, XFS), Hypervisoren und Speicher-Appliances (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker und Podman sowie Netzwerkgeräte (RouterOS, OpenWrt, OPNsense, Cisco IOS). Wo es etwas noch nicht kann, sagt die Dokumentation das. Auch hängt nichts, was es einrichtet, von StorageForge selbst ab: Hören Sie auf, es zu benutzen, und alles läuft als gewöhnliche Konfiguration der darunterliegenden Werkzeuge weiter. Die einzige Ausnahme ist ein Backup-Job, dessen Schlüssel Sie bei jedem Lauf freigeben lassen, nach Ihrer eigenen Wahl.

**Forken Sie es und machen Sie es zu Ihrem.** StorageForge ist als guter Baustein gedacht, nicht als fertiges Produkt, das man so nimmt, wie es ist, oder liegen lässt. Forken Sie es, specken Sie es ab, ändern Sie es oder bauen Sie darauf auf, bis es zu Ihren Bedürfnissen passt: Die Apache-Lizenz erlaubt es Ihnen, ohne dass Sie jemanden fragen müssen. Änderungen, die es wert sind, geteilt zu werden, sind willkommen (siehe [Mitarbeiten](CONTRIBUTING.md)), aber es gibt keine Pflicht dazu.

## Für wen es gedacht ist

- **Homelabs, die über einen einzelnen Rechner hinausgewachsen sind:** ein NAS, ein Hypervisor, einige Container, ein oder zwei VPS und eine Einrichtung, die in der Shell-History und im Gedächtnis einer einzelnen Person lebt.
- **Kleine Unternehmen, in denen ein oder zwei Personen die IT machen,** die wissen müssen, welche Daten es nur in einer Kopie gibt, wer was erreichen kann und was sich geändert hat – ohne Enterprise-Suite und ohne Cloud-Abonnement.

## Ihre Infrastruktur bleibt Ihre

- **Selbst gehostet, ohne Konto.** StorageForge läuft als Docker-Compose-Stack auf einer Maschine, die Ihnen gehört, und es gibt keinen StorageForge-Clouddienst, bei dem Sie sich anmelden müssten. Sein Index Ihrer Hosts bleibt in seiner eigenen Datenbank auf dieser Maschine, und von sich aus kontaktiert es nichts außerhalb Ihres Netzes: Die Release-Prüfung und jeder Alarmkanal sind aus, bis Sie sie einrichten.
- **Gewöhnliche Werkzeuge, gewöhnliche Ergebnisse.** Eine Freigabe, die es anlegt, ist eine NFS- oder Samba-Freigabe, ein Zeitplan ist ein systemd-Timer, eine Firewall-Regel ist eine nftables-Regel, ein Backup ist ein restic-, Borg- oder Kopia-Repository. Wenn Sie StorageForge nicht mehr nutzen, gibt es nichts, wovon Sie wegmigrieren müssten.
- **Open Source unter der [Apache License 2.0](LICENSE).** Lesen, prüfen, ändern und betreiben Sie es. Alles, was dieses README beschreibt, steckt im Open-Source-Code.
- **Post-Quanten-Schlüsselaustausch auf den Kanälen, die es selbst kontrolliert:** hybrides X25519 mit ML-KEM-1024, und Signaturen gepaart mit ML-DSA-87. Wo ein Protokoll eines Drittanbieters noch keine Post-Quanten-Option hat, führt das Krypto-Inventar es als Ausnahme auf, statt es zu verbergen. Siehe [Sicherheit](docs/security.md).
- **Datenschutz ist einfacher, wenn die Daten das Haus nie verlassen.** Index und Logs im eigenen Haus zu behalten hilft Ihnen, Pflichten wie die DSGVO zu erfüllen, aber kein Werkzeug macht Sie allein dadurch konform, und StorageForge behauptet das auch nicht.

## Was es ist und was nicht

StorageForge bringt keinen eigenen Storage-Stack mit. Es meldet sich per SSH an und steuert die Werkzeuge, die Ihre Maschinen ohnehin haben: `rsync`, `zfs`, `btrfs`, LVM, mdadm, NFS, Samba, systemd, `nft` und den Rest. Eine Freigabe, die es anlegt, ist eine gewöhnliche NFS- oder Samba-Freigabe, ein Zeitplan ist ein gewöhnlicher systemd-Timer und eine Kopie ein gewöhnliches `rsync` oder ein Snapshot-Send. Was es hinzufügt, ist die Automatisierung: Es weiß, was auf jedem Host liegt, prüft einen Plan dagegen, bevor irgendetwas läuft, und schreibt das Skript für Sie – Sie müssen sich weder die Befehle noch deren Reihenfolge merken.

Es übernimmt außerdem, was bereits vorhanden ist, sodass sich alles an einer Stelle bearbeiten lässt:

- **Festplatten-Layouts:** Ein gescannter Host öffnet sich im Planer als Entwurf, der aus dem Vorhandenen aufgebaut ist – mit seinen Festplatten, Pools, Subvolumes, LVM, mdadm und Mounts.
- **NFS- und Samba-Freigaben**, die der Scan gefunden hat, lassen sich bearbeiten. Beim Anwenden wird die alte Zeile in `/etc/exports` oder `smb.conf` nach einer Sicherung auskommentiert, und ab dann stellt die eigene Datei von StorageForge die Freigabe bereit.
- **rsnapshot- und snapper-Jobs** lassen sich importieren. Sie behalten ihre eigene Konfiguration und ihre Timer, und StorageForge kann sie ausführen, pausieren, aus ihnen wiederherstellen und ihre Aufbewahrung ändern.
- **Container und VMs** lassen sich als Compose-Datei, Quadlet-Unit, libvirt-XML oder Incus-YAML erfassen; spätere Messungen werden mit dieser Erfassung verglichen.
- **Docker-Engine-Einstellungen:** Die Schlüssel, die Sie ändern, werden in die vorhandene `daemon.json` des Hosts eingefügt, und die alte Datei bleibt erhalten.

Es birgt also dieselben Risiken, wie diese Befehle selbst auszuführen, und verlangt dieselbe Sorgfalt. Jedes Skript zeigt, was es tun würde, bevor es irgendetwas tut – lesen Sie das, bevor Sie anwenden. Halten Sie Backups bereit und einen Zugang zu jeder Maschine, der nicht über SSH läuft, wie Sie es ohnehin tun würden. Betreiben Sie es in Ihrem LAN hinter seinem TLS-Proxy, nicht im Internet.

Es steht unter der [Apache License, Version 2.0](LICENSE), ohne jede Gewährleistung, und niemand, der daran geschrieben hat, haftet für das, was es auf Ihren Rechnern oder mit Ihren Daten anrichtet (Abschnitte 7 und 8 der Lizenz). Releases bis einschließlich 0.6.11 wurden unter der WTFPL, Version 2, veröffentlicht und bleiben unter ihr verfügbar. Ein guter Teil des Codes entstand mit KI-Unterstützung, und einige Funktionen haben das Labor noch nicht durchlaufen (siehe [Wie es getestet wird](#wie-es-getestet-wird)).

## Warum eine Control Plane

Speicher und Netzwerke auf einer Handvoll Maschinen leben meist in der Shell-History, auf einer alten Wiki-Seite und im Gedächtnis einer einzelnen Person. Die wichtigen Fragen lassen sich von dort aus kaum beantworten: Welche Daten gibt es nur in einer Kopie, welche Container nutzen diesen Ordner, passt diese Kopie noch, wer kann diese Freigabe erreichen, und was passiert, wenn diese Festplatte fehlt, während der Job läuft?

Monitoring-Werkzeuge zeigen, wie voll eine Festplatte ist. Backup-Werkzeuge kopieren, worauf man sie ansetzt. Konfigurationswerkzeuge setzen um, was man beschreibt, wissen aber nicht, was auf der Festplatte liegt. StorageForge verbindet das: Es führt ein durchsuchbares Verzeichnis dessen, was jeder Host enthält, und prüft jeden Plan dagegen, bevor irgendetwas läuft.

StorageForge wird aktiv und offen entwickelt. Es ist jung: Lesen Sie [Aktueller Stand](#aktueller-stand), bevor Sie ihm Daten anvertrauen, die Sie nicht verlieren dürfen.

## Funktionen

**949 Funktionen sind gebaut**, 35 weitere sind geplant. [Was StorageForge kann](docs/capabilities.md) listet jede davon als einen Baum auf. Kurz gefasst:

- **Dateien:** ein Index jedes Hosts per SSH, durchsuchbar nach Name, Größe, Alter, Host oder Ordner in der Web-Oberfläche oder per CLI; was sich zwischen Scans geändert hat, doppelte Ordner, kalte Daten, Kapazitätstrends und Host-Logs; Git-, Docker- und Podman-Inventar; Ordnerschritte (anlegen, verschieben, in den Papierkorb, Berechtigungen, sicheres Löschen, Archive).
- **Speicher:** Festplatten und Partitionen, Formatieren, SMART-Zustand und sicheres Löschen; Mounts und `/etc/fstab`; btrfs, ZFS, LVM, mdadm und LUKS, vom Anlegen eines Pools bis zum Tausch einer Festplatte; ein RAID-Rechner; ein Planer, der einen ganzen Host entwirft und Bash-, Ansible-, systemd- und Blueprint-Dateien exportiert.
- **Freigaben und entfernter Speicher:** NFS, SMB, SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs und GlusterFS, Server und Clients in einem Deploy und auf ihre Clients beschränkt; jedes rclone-Remote auf einem Host eingebunden, mit rclone crypt.
- **Backups und Kopien:** Jobs für Kopie, Spiegel, Rotation, rsnapshot, Git-Archiv und Prüfung; btrfs- und ZFS-Snapshot-Sends zwischen Hosts; restic, Borg, Kopia und Proxmox Backup Server; geplante VM-Backups und Wiederherstellungstests; Import vorhandener rsnapshot- und snapper-Jobs; ein 3-2-1-Schutzraster und Warnungen bei der letzten Kopie; nächtliche Backups von StorageForge selbst.
- **Snapshots:** btrfs-, ZFS-, LVM- und VM-Snapshots, stillgelegte Container-Stacks, Sperren, Aufbewahrungsrichtlinien und eine Vorschau vor dem Rollback.
- **Workloads:** jeder Container und jede VM auf einer Seite, über Docker, Podman, LXC, Incus, libvirt und Proxmox VE hinweg; anlegen, ändern, starten, stoppen, Snapshots machen, übernehmen und entfernen, jeweils als geprüfter Plan; VMs aus Cloud-Images, ISOs oder physischen Festplatten; Laufzeitumgebungen werden für Sie installiert; Exporte nach Terraform, OpenTofu, Puppet und Ansible.
- **Hosts und Neuaufbau:** gespeicherte Host-Konfigurationen mit Diffs und Neuinstallations-Skripten; Klonen und Migrieren zwischen physischen Maschinen und VMs; ein zweites System neben dem ersten; Systemupdates auf Hosts mit apt, dnf, zypper und pacman; Notfallwiederherstellung für den Controller selbst.
- **Netzwerk:** Bridges, VLANs, Bonds, Routen und Adressen; Firewall-Regeln für nftables, iptables, firewalld und ufw mit Rollback-Timer; private Netze (das eigene WireGuard-Netz von StorageForge, WireGuard, Tailscale, Headscale, NetBird, ZeroTier, Nebula, OpenZiti, Netmaker, OpenVPN, strongSwan); Tunnel (Cloudflare Tunnel, Pangolin, frp, ngrok); Netzwerkgeräte (RouterOS, OpenWrt, OPNsense, Cisco IOS) über eine einheitliche Sprache mit Rollback auf dem Gerät; eine Infrastrukturkarte, die beantwortet, wer einen Port erreicht, was offenliegt und was sich geändert hat.
- **Sicherheit:** ein Sicherheitszentrum mit Härtungs-Baseline, Integritäts- und Erkennungsprüfungen und Nachweispaketen; Härtungsschritte für Kernel, SSH, SELinux und AppArmor; eine SSH-Zertifizierungsstelle; Rollen, FIDO2-Schlüssel und erneute Authentifizierung; ein hashverkettetes Audit-Log; eine optionale Schlüssel-Enklave als VM; Image-Scans mit Trivy, Grype und OpenSCAP; eine auditierte Web-Konsole.
- **Ransomware-Abwehr:** Köderdateien, eine hostseitige Notbremse, Aufbewahrungssperren, Quarantäne- und Airgap-Schritte, Ansichten zu Schadensradius und Clean Room, Playbooks und eine Zeitleiste. Siehe [Ransomware-Abwehr](docs/ransomware-defense.md).
- **Secrets und Schlüssel:** ein verschlüsselter SSH-Schlüssel-Vault (Argon2id, AES-256-GCM), ein Secret-Speicher, der Secrets über die Standardeingabe an Hosts liefert, festgepinnte Host-Schlüssel und API-Tokens mit Ablaufprüfung.
- **Überwachung und Alarme:** ein Benachrichtigungszentrum, gespeist aus Jobs, Drift, Scans, Mounts, Festplatten, Pools, Backups, Zertifikaten und Geräten; Kanäle für ntfy, Gotify, Webhooks, PagerDuty und SMS; Log-Regeln und Anomalien; SMART, CPU, Arbeitsspeicher, I/O, Scrubs und RAID-Rebuilds.
- **Änderungspläne und Deploys:** gestaffelte, geprüfte Schritte, die zu Bash oder Ansible werden; ein signierter Runner auf jedem Host; ein Scheduler mit Zeitfenstern, Jitter und Begrenzung paralleler Läufe; Drift-Erkennung für alles Ausgerollte; Remote-Nodes hinter NAT über einen Tunnel.
- **Edge (im Branch `proxy`):** lokale Dienste über einen Exit veröffentlichen, den Sie unter Ihren eigenen Hosts auswählen, oder über einen Gast hinter der einen öffentlichen Adresse eines Proxmox-VE-Hosts: nginx mit ModSecurity und dem OWASP CRS, Zugriffsregeln, die standardmäßig verweigern, Anmeldung über Authelia, Zertifikate per ACME (HTTP-01 oder DNS-01), Ihre Domains und DNS-Einträge mit Exits als Nameserver, CrowdSec, Smartphones und Laptops über einen ständig aktiven WireGuard-Tunnel, eine Besucherkarte und Alarme; eingerichtet mit einem Assistenten in sechs Schritten als ein Plan, oder eigenständig und später übernommen. Noch nicht im Labor getestet. Siehe [SF Edge](docs/edge.md).
- **Toolbox:** ein signierter Katalog von Werkzeugen zum Installieren und Entfernen auf Hosts, etwa WireGuard, Caddy, Prometheus, Grafana, Uptime Kuma und Wazuh, jeweils mit vorab angezeigter Erreichbarkeit und Risiko. Siehe [Toolbox](docs/toolbox.md).
- **Integrationen:** Proxmox VE, Proxmox Backup Server, TrueNAS, Xen Orchestra, Portainer, Dockhand, Komodo und Pangolin über ihre APIs; Exporte nach NetBox, Grafana, Obsidian-Canvas und Markdown-Berichte.
- **Agent (optional):** ein kleiner Agent in Rust, der sich zum Controller verbindet, um Dateiänderungen zu beobachten und signierte Plugins auszuführen, und nie selbst lauscht. Siehe [Agent](docs/agent.md).
- **Oberflächen:** eine Web-Oberfläche mit Befehlspalette, Tastenkürzeln und Deep Links sowie WCAG-AA-Kontrast im hellen und dunklen Design (siehe [Barrierefreiheit](ACCESSIBILITY.md)); eine vollständige CLI; eine API mit denselben Berechtigungen wie die Oberfläche.

## Wie es funktioniert, Schritt für Schritt

1. **Scannen.** Ein gebundener Vault-Schlüssel verbindet sich per SSH und führt gewöhnliche, nur lesende Befehle aus: `find`, `findmnt`, `lsblk`, `df`, `ip`, `ss`, `journalctl`, `zpool`, `git`, `docker` und die Abfragen des Paketmanagers. Außerdem liest es Dateien wie `/etc/fstab`, die Samba-Konfiguration und die `authorized_keys` jedes Kontos. Ein Scan installiert nichts; das Einzige, was er hinterlässt, ist ein kurzlebiger temporärer Ordner in `/tmp`, den er wieder entfernt.
2. **Ansehen.** Topologie, Suche und die Inventar-Panels antworten aus dem Index, ohne sich mit einem Host zu verbinden.
3. **Entwerfen.** Markieren Sie Tiers, Schutz, Exporte und Links. Ihre Absichten überstehen erneute Scans.
4. **Planen.** Stellen Sie Änderungen, Verschiebungen, Freigaben oder eine Aufgabe zusammen. Jede davon wird schon beim Bearbeiten gegen den Index geprüft.
5. **Ausführen.** Laden Sie das Skript herunter und führen Sie es selbst aus, oder rollen Sie es über den Runner auf dem Host aus, der nur von StorageForge signierte Skripte ausführt. Ohne Optionen gestartet, meldet ein Skript nur `ok`, `missing` oder `conflict`. Es ändert erst dann etwas, wenn Sie sein Modus-Flag übergeben (`--apply`, oder `--run`, `--install` bzw. `--cutover` bei Verschiebungen und Aufgaben).
6. **Erneut scannen.** Der nächste Scan zeigt das Ergebnis und meldet Drift, wenn etwas Ausgerolltes von Hand geändert wurde.

Die Regeln, denen jede Funktion folgt, stehen unter [Konzepte](docs/de/concepts.md#die-regeln).

## Was es auf Ihren Hosts hinterlässt

Alles, was StorageForge auf einem Host einrichtet, funktioniert auch ohne StorageForge. Generierte Skripte und Units bringen ihre eigenen Hilfsfunktionen mit und rufen nichts auf dem Controller auf, das sie zum Laufen brauchen.

- **Zeitpläne, Storage-Aufgaben und Jobs** (Kopien, Spiegel, rsnapshot, Git-Spiegel, Snapshot-Sends samt deren Prüfungen und Rotationen) laufen über systemd-Timer auf dem Host, oder per cron, wo es kein systemd gibt. Der Controller startet sie nie. Ein Lauf meldet sich beim Controller zurück, wenn er kann; wenn nicht, sagt das Skript das, hält den Eintrag für den nächsten Scan auf dem Host fest und macht weiter.
- **Freigaben, Mounts, Firewall-Regeln, private Netze, Tunnel und der Köder-Wächter gegen Ransomware** sind gewöhnliche Dienste und Konfiguration und kommen nach einem Neustart von selbst wieder.
- **Installierte Skripte lassen sich lesen und von Hand ausführen.** Ohne Flags berichten sie nur, sodass Sie sehen, was eines tun würde, ohne dass sonst etwas laufen muss.

Manches braucht dagegen den Controller oder etwas, das Sie selbst aufbewahren:

- Neue Deployments und Änderungen, Scans, Alarme und die Web-Ansichten.
- **Schlüssel für LUKS und rclone crypt liegen im Vault des Controllers.** Bewahren Sie von jedem eine Offline-Kopie auf: Ohne sie kann ein Host einen verschlüsselten Pool nach einem Neustart nicht wieder öffnen, wenn der Controller weg ist.
- SSH-CA-Hostzertifikate (90 Tage) und Nebula-Zertifikate (standardmäßig zwei Jahre) werden vom Controller erneuert.
- In einem privaten Netz, in dem der Controller selbst der Hub ist, erreichen sich die Hosts über ihn nicht mehr, sobald er weg ist.
- Aufbewahrungssperren werden über den Controller aufgehoben. Ohne ihn muss root auf dem Host sie von Hand aufheben.

Das Entfernen des Deploy-Zugangs (`storageforge-index deploy setup-script --remove`, als root ausgeführt) nimmt StorageForge sein Konto, den Runner und die sudo-Regel weg und lässt Daten, Freigaben und Timer stehen. Ein Job oder Snapshot-Send, der sich von einem anderen Host aus auf diesem Host anmeldet, nutzt genau dieses Konto – verlegen oder entfernen Sie solche Jobs also vorher. Jede Art von Komponente, die StorageForge installiert (Zeitpläne, Aufgaben, Jobs, der Köder-Wächter, der Agent, der Scan-Zugang), hat ihre eigene Deinstallation.

## Was es auf einem Host öffnen kann und was nicht

StorageForge öffnet nie von sich aus einen Port und lockert nie selbstständig eine Firewall. Jede Öffnung geht auf etwas zurück, das ein Mensch entworfen und angewendet hat, und der Plan sagt vor dem Ausführen, was er öffnen wird. Die einzigen Firewall-Änderungen, die es ohne Anwenden durch eine Person vornimmt, sind Sperren: die Ransomware-Notbremse, sobald Sie sie scharf geschaltet haben.

- **Scannen** öffnet keinen Port, ändert keine Firewall-Regel und fügt nichts hinzu. Es sieht nur, was das Scan-Konto lesen darf.
- **Lesender Scan-Zugang** (optional, einmalig als root eingerichtet) fügt keine sudoers-Regel hinzu. Er legt eine Gruppe an, Kopien von `find` und `sha256sum`, die jede Datei lesen und nichts schreiben können, einen Schlüssel, mit dem der Host seine Scan-Ergebnisse signiert, und einen stündlichen root-Job, der SMART- und btrfs-Zustand erfasst.
- **Deploy-Zugang** (optional) öffnet keinen Port und fasst weder die Firewall noch `sshd_config` an. Er legt ein Systemkonto ohne Passwort an, dessen SSH-Schlüssel nur den Runner starten kann, sowie eine sudoers-Datei, mit der dieses Konto zwei Dinge als root ausführen darf: den Runner und den festen Satz an Aktionen, mit denen sich Jobs gegenseitig bedienen. Der Runner prüft auf dem Host, dass jedes Skript von genau diesem Controller, für genau diesen Host, innerhalb der letzten zehn Minuten signiert wurde und noch nie gelaufen ist. Ein gestohlener Deploy-Schlüssel allein führt nichts aus.
- **Das sudo-Passwort**, das Sie zum Einrichten eines Zugangs eingeben, geht an genau diese eine SSH-Sitzung und wird nie gespeichert, protokolliert oder ins Audit-Log geschrieben. Es wird nur an einen Host gesendet, dessen Schlüssel ein Mensch verglichen und bestätigt hat. Sie können das Einrichtungsskript stattdessen auch selbst als root ausführen.
- **Was beim Anwenden Ports öffnet:** Freigaben, Toolbox-Werkzeuge, private Netze und Tunnel. Beim Anwenden einer Freigabe wird auch ihr Port in der Host-Firewall geöffnet: mit ufw nur für die Clients, die Sie angeben, mit firewalld oder ohne angegebene Adressen dagegen für jede Quelle. S3, WebDAV und rclone serve lauschen auf allen Interfaces, ebenso Toolbox-Werkzeuge, deren Aufgabe es ist, dem Netz Dienste bereitzustellen (WireGuard, OpenVPN, Samba, NFS, Caddy, Traefik und einige andere). Die meisten anderen Werkzeuge lauschen auf Loopback. Ein Tunnel kann einen Dienst veröffentlichen, ohne einen Port zu öffnen – eine Auswertung der Firewall zeigt ihn dann nicht.
- **Firewall- und SSH-Regeln** ändern sich nur durch einen Planschritt. Eine Allow-Regel ohne Quelle bedeutet „von überall“. Auf Routern und anderen Netzwerkgeräten setzt jede Änderung zuerst einen Rollback-Timer auf dem Gerät selbst, der die Änderung rückgängig macht, falls sie nicht bestätigt wird – selbst wenn StorageForge nicht mehr da ist. Auf Linux-Hosts ist dieser Timer optional.
- **Der Agent** ist auf jedem Host aus, bis ihn jemand einschaltet. Er lauscht nie: Er baut selbst die Verbindung zum Controller auf und setzt eine Firewall-Regel, die ihn darauf beschränkt, nur den Controller zu erreichen. Über diese Verbindung kann der Controller nur Plugins schicken, die Sie freigegeben haben, niemals Befehle.
- **Der Controller** veröffentlicht einen einzigen Port, 8443, nur HTTPS, auf allen Interfaces, sofern Sie nicht `STORAGEFORGE_HTTPS_BIND=127.0.0.1` setzen. Ohne Anmeldung erreicht man nur das Anmeldeportal, einen Health-Check und Endpunkte für Berichte, die jeweils ein eigenes Token verlangen. Remote-Knoten (Port 2222), der Agent-Empfänger (7843) und netconsole sind separate Erweiterungen, die aus sind, bis Sie sie starten.

Das Eine, das Sie im Kopf behalten sollten: Sobald ein Host Deploy-Zugang hat, kann jeder, der StorageForge kontrolliert und die Berechtigung `hosts.command` besitzt, dort eigene Befehle als root ausführen. Das ist nicht mehr als der root-Zugang per SSH, den Sie ihm gegeben haben, macht den Controller aber schützenswert. Der übrige Schutz:

- **SSH-Schlüssel sind im Ruhezustand verschlüsselt.** Ein mit Argon2id aus dem Vault-Secret abgeleiteter Schlüssel umhüllt für jeden SSH-Schlüssel einen eigenen AES-256-GCM-Schlüssel. Ein Schlüssel wird nur dann in gesperrten Speicher entschlüsselt, wenn eine Aufgabe ihn braucht, an einen ssh-agent übergeben, der nur für diese Aufgabe existiert, und danach gelöscht. Mit der optionalen [Schlüssel-Enklave](docs/secrets.md), einer kleinen VM ohne Netzwerk und ohne Festplatte, bleiben Vault-Schlüssel und SSH-Schlüssel innerhalb der VM, und Signaturen werden dort erzeugt. RSA-Schlüssel und importierte Schlüssel durchlaufen den Controller einmal, beim Import.
- **Backups enthalten nie das Vault-Secret.** Bewahren Sie es an einem anderen Ort auf. Schalten Sie das [zweite Schloss](docs/security.md) ein, dann öffnet das Secret allein gar nichts.
- **Plan-Secrets** (Auth-Keys, Passwörter, Tokens) bleiben im Vault, bis ein Plan angewendet wird. Sie gelangen über die Standardeingabe des signierten Laufs auf den Host und landen im Arbeitsspeicher unter `/run/storageforge/secrets`. Sie tauchen nie in einem Plan, einem Skript, einem Export, in der Ausgabe eines Laufs oder im Audit-Log auf.
- **Jede Aktion prüft eine Berechtigung.** Rollen sind Mengen von Berechtigungen, vier davon sind eingebaut. Das Ausführen von Befehlen auf Hosts und andere sensible Aktionen fragen nach fünf Minuten erneut nach Ihrem Passwort. Ein FIDO2-Schlüssel kann Sie anmelden und Notfallaktionen bestätigen. Sitzungen dauern standardmäßig 30 Minuten, und fehlgeschlagene Anmeldungen werden ratenbegrenzt. Rollen gelten für die Web-Oberfläche und die API. Die CLI auf dem Server hat vollen Zugriff.
- **Host-Schlüssel:** StorageForge führt eine eigene `known_hosts` und ignoriert `~/.ssh/config`. Es speichert den Schlüssel eines Hosts beim ersten Scan; ein geänderter Schlüssel schlägt danach fehl. Bevor es ein Passwort sendet oder die Konsole öffnet, muss ein Mensch den Fingerabdruck bestätigen.
- **Das Audit-Log ist nur erweiterbar (append-only) und per Hash verkettet,** und `storageforge-index audit verify` prüft es. Ohne die Enklave werden Einträge, die am Ende des Logs abgeschnitten wurden, nicht erkannt. Mit ihr schon.

[Sicherheit](docs/security.md) beschreibt das vollständige Bild.

## Wie es getestet wird

- **Unit-Test-Suite:** rund 4.710 Tests in drei Blöcken. *Light* ist reines Python plus die API. *Medium* führt die generierten Bash-Skripte gegen Platzhalter-Werkzeuge aus, testet den Scheduler, nft und iptables im Prüfmodus sowie die echte Rust-Enklave und den Agent. *Heavy* nutzt Chromium über Playwright, ein echtes sshd, Docker, die Kernel-Firewall und WireGuard. Property-Tests laufen in jedem Light-Durchlauf und noch einmal mit 2.000 Beispielen und frischem Seed in einem *Deep*-Durchlauf.
- **Beide Datenbanken, bei jedem Release:** Jedes Release ab 0.6.4 durchläuft Light, Medium und Heavy auf SQLite und auf PostgreSQL 16. Jeder PostgreSQL-Durchlauf spielt alle Migrationen auf eine frische Datenbank ein. Das Upgrade einer bestehenden 0.5.x-PostgreSQL-Datenbank ist nicht getestet.
- **CI** (GitHub und Forgejo) führt jeden Block auf beiden Datenbanken aus, dazu ruff und shellcheck, zizmor über die Workflows, eine Prüfung, dass der Browser-Planer und `capacity.py` übereinstimmen, die Rust-Tests der Agent- und Wire-Crates und baut das Image der Schlüssel-Enklave zweimal, um zu prüfen, dass es reproduzierbar ist. Der Image-Scan-Job (Trivy und Grype) ist rot wegen bekannter Probleme im Kernel der Enklave und im Basis-Image, über die noch entschieden werden muss.
- **Jede Funktion ist ihren Tests zugeordnet:** `tests/feature_map.py` listet jede Funktion mit ihren Unit-Tests und Laborprüfungen, und ein Test schlägt fehl, wenn eine Funktion, eine Route oder ein Befehl keine hat.
- **Das [KVM-Labor](docs/kvm-lab.md)** scannt, rollt aus, sendet zwischen Hosts und macht gezielt Dinge kaputt – auf Wegwerf-VMs mit Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux und Alpine, mit btrfs, ZFS, LVM, mdadm, LUKS und XFS, dazu Proxmox VE, TrueNAS, XCP-ng, RouterOS, OpenWrt und OPNsense. Es arbeitet überwiegend über die API; eine Prüfung lädt jede Seite der Web-Oberfläche. Der letzte vollständige Durchlauf am 2026-11-17 für 0.5.3 bestand 589 Prüfungen, keine schlug fehl, 2 wurden übersprungen.
- **Noch nicht im Labor getestet:** Kein 0.6.x-Release hat das Labor durchlaufen. Das meiste, was 0.6.0 hinzugefügt hat, ist nur gebaut und per Unit-Tests geprüft, darunter die Workloads-Seite, die Plattformanbindungen, die Toolbox, der Agent, die SSH-CA, die Schritte für private Netze und ein Großteil der Arbeit an Sicherheit, Netzwerk und Migration. Das [Changelog](CHANGELOG.md) sagt, was davon betroffen ist. Alpine lässt sich scannen, Deployments werden aber abgelehnt, weil es dort weder bash noch systemd gibt.
- **Was noch kein Test prüft:** Ein Test prüft, dass Skripte das gemeinsame Kit vollständig mitbringen, und die Job-, Send- und Scheduler-Tests führen die echten Host-Programme ohne Controller aus. Noch kein Test kappt den Controller mitten in einem Lauf oder prüft jedes generierte Skript darauf, dass es eigenständig ist.

## Installation

**Sie brauchen** eine Linux-Maschine mit Docker und Compose v2, die Ihre Hosts per SSH erreicht, sowie Hosts mit einem SSH-Server. Auf einem Host muss nichts installiert werden, um ihn zu scannen. [Installation und Einrichtung](docs/de/install.md) ist die vollständige Anleitung: Einstellungen, Zertifikate, erster Admin, Lese- und Deploy-Zugang, die optionalen Teile, Upgrade und Entfernen.

**In einer Zeile.** Auf der Maschine, auf der StorageForge laufen soll:

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

Das Skript klont das Repository, checkt das neueste Release aus, baut und startet den Stack, wartet, bis er gesund ist, und zeigt die nächsten Schritte an. Docker installiert es nie für Sie. Im Terminal fragt es zuerst nach Installationsort, Branch, Datenbank, Netzwerk, Anzeigename und Logo, dem Namen für die Anmeldung und dem ersten Admin, automatischen Updates und den Funktionen, die eingeschaltet sein sollen, und zeigt dann den Befehl, der ohne Fragen genauso installiert. Hängen Sie `-s -- --branch mcp` (oder `proxy`, `mcp-proxy`, `main`) hinter `sh` an, um einen Branch zu betreiben, `--postgres` für PostgreSQL, `--localhost`, damit die Web-Oberfläche auf dieser Maschine bleibt, `--auth-domain NAME` für den Namen, unter dem Browser sie öffnen (etwa `sf.home.lan`; vorgegeben ist der volle Name dieser Maschine), `--auto-update`, um von da an jedes neue signierte Release dieses Branches zu installieren, und `--help` für den Rest. Führen Sie es erneut aus, um zu aktualisieren. Um es vorher zu lesen: `curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh -o install.sh && less install.sh && sh install.sh`.

**Oder von Hand, Schritt für Schritt:**

**1. Starten.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env   # der Name, unter dem Browser sie öffnen (ab main)
docker compose up -d --build
```

`v0.6.11` ist das neueste Release. Checken Sie stattdessen `main` aus für das, was seitdem hinzugekommen ist, oder `mcp`, `proxy` bzw. `mcp-proxy` für diese Funktionen (siehe [Aktueller Stand](#aktueller-stand)).

**2. Das Vault-Secret an einem anderen Ort aufbewahren.** Ohne es lassen sich die SSH-Schlüssel im Vault nicht lesen, und Backups enthalten es nie.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Den ersten Admin über einen Einladungslink anlegen, dann anmelden.**

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

Das gibt einen einmaligen Link aus, `https://storageforge.lan:8443/invite/…` (der Name in `STORAGEFORGE_AUTH_DOMAIN`), und seinen QR-Code für ein Telefon. Das Installationsprogramm legt diesen Link selbst an, wenn Sie den Admin nennen und kein Passwort angeben, und gibt sonst diesen Befehl in seinen letzten Schritten aus; ist der Link verloren oder abgelaufen, gibt `setup invite admin --renew --qr` einen neuen. Öffnen Sie den Link: Die Seite lässt Sie die eigene Web-Zertifizierungsstelle dieses Servers installieren, die sein Zertifikat signiert (vergleichen Sie vorher ihren Fingerabdruck mit `docker compose exec storageforge storageforge-index tls state`), ein Passwort wählen, sich dann am Portal anmelden und einen zweiten Faktor hinzufügen. Den Einmalcode, mit dem das Portal bestätigt, dass Sie es sind, zeigt die Einladungsseite. Danach öffnet sich die Seite **Setup**: weitere Personen gesammelt einladen und Ihre Server gesammelt verbinden. (`authelia user add` legt stattdessen ein Konto mit Passwort an; dessen Code steht unter `/account/code`.)

**4. Einen Host scannen.** Legen Sie auf dem Host ein Konto `scan` ohne Passwort an. Erzeugen Sie dann einen Schlüssel im Vault und legen Sie dessen öffentlichen Teil dort in `~scan/.ssh/authorized_keys` ab, oder nutzen Sie **Keys → Install on a host**. Danach:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

**5. Optional** geben Sie dem Host lesenden Scan-Zugang (**Access**), damit Scans jede Datei sehen. **Wenn StorageForge Dinge ändern soll,** richten Sie den Deploy-Zugang ein (**Deploy → Set up…**). Beides fragt einmalig nach einem sudo-Passwort, nur für diese eine Sitzung.

Um es auszuprobieren, ohne einen echten Host anzufassen, führt `examples/demo/demo.sh` den gesamten Ablauf gegen ein Wegwerf-SSH-Ziel aus. Ohne Docker siehe [Installation und Einrichtung → Ohne Docker](docs/de/install.md#5-ohne-docker).

## Aktueller Stand

- **`main` ist weitgehend stabil** (der Eigentümer, 2026-12-12). Es ist die Basis: Speicher und das Grundlegende. Fehlerbehebungen landen dort zuerst, und es ist das, was Sie betreiben, wenn Sie einem Branch statt einem Release folgen. „Weitgehend“ heißt: Was das [Changelog](CHANGELOG.md) als *built, not lab-tested* markiert, ist im Labor noch keiner echten Maschine begegnet (siehe [Wie es getestet wird](#wie-es-getestet-wird)).
- Version 0.6.11 (2026-11-27) ist das neueste Release; `main` enthält seitdem mehr, aufgeführt unter *Unreleased* im [Changelog](CHANGELOG.md). Jeder Branch hat eigene signierte Release-Tags: `vX.Y.Z` auf `main` und `vX.Y.Z-mcp`, `vX.Y.Z-proxy` und `vX.Y.Z-mcp-proxy` auf den anderen, alle mit derselben Version, sodass sich eine Installation jedes Branches selbst aktualisieren kann ([Updates](docs/operations.md#updates)).
- Vier Branches werden gepflegt, auf GitHub und auf dem Forgejo des Projekts:

  Die vier Branches sind [oben auf dieser Seite](#storageforge) beschrieben.

  `main` wird in die anderen drei gemergt, während es sich weiterentwickelt, und `mcp-proxy` übernimmt `mcp` und `proxy`, während diese sich weiterentwickeln. Eine Funktion wandert erst nach `main`, wenn der Eigentümer es sagt.
- Es ist für ein LAN hinter seinem TLS-Proxy gedacht. Veröffentlichen Sie es nicht im Internet. Der einzige Port, der dorthin zeigen darf, ist der optionale [Tunnel für Remote-Knoten](docs/remote-nodes.md).
- Ab 0.6.2 folgt die Entwicklung der [Roadmap für 0.7.0](roadmap-0.7.0.md): Das Backend wird konsolidiert, sodass jede Aufgabe an genau einer Stelle erledigt wird, mit Fehlerbehebungen nebenbei. Was noch kein echtes Gerät und keinen echten Dienst gesehen hat, steht im [Changelog](CHANGELOG.md), in [roadmap.md](roadmap.md) und in [progress.md](progress.md).

## Wegweiser

| Wo | Was |
| :--- | :--- |
| [docs/](docs/de/README.md) | Die gesamte Dokumentation, beginnend mit [Installation und Einrichtung](docs/de/install.md), [Erste Schritte](docs/de/getting-started.md), [Konzepte](docs/de/concepts.md) und [Was StorageForge kann](docs/capabilities.md) |
| [storageforge-indexer/](storageforge-indexer/README.md) | Der Code |
| [CHANGELOG.md](CHANGELOG.md) | Was sich geändert hat |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Mitarbeiten |
| `notebook/` | Audit-Ergebnisse und die Roadmap, als Obsidian-Vault |
