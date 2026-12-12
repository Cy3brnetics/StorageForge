[English](../getting-started.md) | **Deutsch** | [Français](../fr/getting-started.md) | [Español](../es/getting-started.md) | [Italiano](../it/getting-started.md)

> **Hinweis:** Dies ist eine Übersetzung des [englischen Originals](../getting-started.md) auf dem Stand von Commit `8fee5da7`. Bei Abweichungen oder Unklarheiten gilt das englische Original.

<!-- sf-translation-header-end -->

# Erste Schritte

StorageForge läuft als ein Container (die Anwendung) hinter einem nginx-Container (TLS). Für die Entwicklung lässt es sich auch direkt mit Python starten. Diese Seite beschreibt den kurzen Weg; [Installation und Einrichtung](install.md) ist die vollständige Anleitung, Schritt für Schritt, jeweils mit einer Prüfung, ob der Schritt funktioniert hat.

## Voraussetzungen

**Auf der StorageForge-Maschine:** Docker mit Compose v2, oder Python 3.10+ mit dem OpenSSH-Client (`ssh`, `ssh-agent`, `ssh-add`, `ssh-keygen`) ab Version 9.0: StorageForge verwendet standardmäßig ausschließlich Post-Quanten-Schlüsselaustausch, der mindestens 8.5 voraussetzt (`sntrup761x25519`; 9.9 für `mlkem768x25519`). RHEL 8, Ubuntu 20.04 und Debian 11 liefern ältere Versionen aus; damit verbindet sich StorageForge mit nichts, bis OpenSSH aktualisiert ist.

**Auf den Hosts, die Sie scannen:** ein SSH-Server und die Werkzeuge, die eine Linux-Installation ohnehin mitbringt: `find`, `findmnt`, `lsblk`, `df`. Wenn vorhanden, nutzt es außerdem `zpool`, `sha256sum`, `git`, `docker` oder `podman`. Für das Scannen wird nichts installiert. Deployments fügen einen kleinen Runner hinzu, beschrieben unter [Deployments](../deployments.md).

## Installation mit Docker

Im Verzeichnis `storageforge-indexer/`:

```bash
docker compose up -d --build
docker compose exec storageforge storageforge-index user add admin
```

Das erste Deployment führt den einmaligen Dienst `init-secrets` aus, der das Vault-Secret, das Session-Secret und ein selbstsigniertes Zertifikat in Docker-Volumes anlegt und sich dann beendet. Auf dem Host ist dafür kein Schritt nötig, sodass ein Stack-Manager das Repository unverändert ausrollen kann. Das Zertifikat enthält den Hostnamen und die Hauptadresse des Hosts; setzen Sie `STORAGEFORGE_TLS_NAMES` vor dem ersten Deployment, um weitere hinzuzufügen. Vorhandene Secrets in `./secrets` werden übernommen statt ersetzt.

Sichern Sie das Vault-Secret an einem anderen Ort: Ohne es lässt sich der Vault nicht entschlüsseln, und Backups enthalten es nie. `docker compose down -v` löscht es.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

Der zweite Befehl oben fragt nach einem Passwort (mindestens 12 Zeichen). Öffnen Sie `https://<this machine>:8443`, akzeptieren Sie das Zertifikat einmalig (vergleichen Sie dazu den Fingerabdruck in `docker compose logs init-secrets`) und melden Sie sich an.

![Anmeldeseite](../images/login.jpg)

Der Proxy lauscht auf allen Interfaces, damit das LAN ihn erreicht. Um ihn auf diese Maschine zu beschränken, setzen Sie `STORAGEFORGE_HTTPS_BIND=127.0.0.1` in `.env`. StorageForge ist nicht dafür gedacht, aus dem Internet erreichbar zu sein.

## Einen Schlüssel hinzufügen und einen Host scannen

Schlüssel liegen im verschlüsselten Vault. Das geht über das Panel **Keys** in der Web-Oberfläche oder per CLI:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Das gibt den öffentlichen Schlüssel aus. Dann entweder:

- tragen Sie ihn selbst auf jedem Host in `~scan/.ssh/authorized_keys` ein, oder
- nutzen Sie **Keys → Install on a host**; das führt einmalig `ssh-copy-id` mit dem Passwort des Host-Benutzers aus und prüft anschließend, dass die Anmeldung per Schlüssel funktioniert.

Binden Sie den Schlüssel an die Hosts, die er erreichen darf. Eine Bindung kann einen einzelnen Host, ein Glob-Muster oder einen CIDR-Bereich nennen:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Scans lassen sich auch unter **Scans** in der Web-Oberfläche starten. Gebundene Hosts werden standardmäßig alle 6 Stunden erneut gescannt (`STORAGEFORGE_SCAN_INTERVAL`).

Um einen vorhandenen Schlüssel zu importieren, leiten Sie ihn per Pipe hinein, damit er nie ins Dateisystem des Containers geschrieben wird:

```bash
docker compose exec -T storageforge storageforge-index vault add --name nas --key-file - < ~/.ssh/id_ed25519
```

Oder legen Sie Schlüsseldateien vor dem Start in `./keys/` ab: Der Entrypoint importiert jede davon (der Dateiname wird zum Schlüsselnamen) aus einem schreibgeschützten Mount. Der Container liest sie über Ihre Gruppe, machen Sie sie also für die Gruppe lesbar (`chmod 0640 keys/*`; führen Sie einmal `docker/init-secrets.sh` aus, damit `keys/` selbst `0750` bekommt). Ein Schlüssel, den er nicht lesen kann, wird im Log genannt (`docker compose logs storageforge`).

## Den Docker-Host selbst scannen

Verbindungen vom Container zu seinem eigenen Host kommen über die Bridge `br-sforge` an, nicht aus dem LAN. Eine Host-Firewall, die SSH nur aus dem LAN erlaubt, verwirft sie, und Scans scheitern mit „Connection timed out“. Mit ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## Die Demo ausprobieren

`examples/demo/demo.sh` führt den gesamten Ablauf durchgängig gegen einen Wegwerf-Container als SSH-Ziel aus, in einem separaten Compose-Projekt mit eigenem Netz. Es erzeugt einen Vault-Schlüssel, bindet ihn, scannt das Ziel mit Prüfsummen, importiert den Beispielentwurf `atlas` und gibt Anmeldedaten für `https://127.0.0.1:9443` aus.

```bash
examples/demo/demo.sh
```

## Ohne Docker

```bash
pip install .                    # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"     # keep it; it unlocks the vault
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Die Datenbank liegt standardmäßig unter `~/.local/share/storageforge/index.db`. Ohne `STORAGEFORGE_SESSION_SECRET` enden Sitzungen bei jedem Neustart des Servers. Unverschlüsseltes HTTP ist auf Loopback in Ordnung; für alles andere schalten Sie einen TLS-Proxy davor und setzen `STORAGEFORGE_COOKIE_SECURE=1` und `STORAGEFORGE_PROXY_HOPS=1`.

Sie können auch ohne Vault scannen, mit einer Schlüsseldatei auf der Kommandozeile:

```bash
storageforge-index scan --host nas-02 --user backup --key ~/.ssh/nas
storageforge-index scan --local                      # this machine, no SSH
```

> `--host localhost`, `127.0.0.1` oder `::1` ohne `--user` oder `--key` scannt ebenfalls diese Maschine ohne SSH und ignoriert `--port`. Verwenden Sie einen anderen Namen oder eine andere Adresse, um einen SSH-Server auf einem Loopback-Port zu erreichen. Siehe das [Audit](../audit-2026-10-29.md#cli).

## Wie es weitergeht

- [Installation und Einrichtung](install.md) macht hier weiter: Lese- und Deploy-Zugang, libvirt, die Konsole, Alarme, Backups, Upgrades.
- [Konzepte](concepts.md) erklärt, wie Scans, Entwürfe, Pläne und Deployments zusammenspielen.
- [Web-Oberfläche](../web-ui.md) führt durch die Ansichten.
