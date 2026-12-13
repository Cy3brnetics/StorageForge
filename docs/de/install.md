[English](../install.md) | **Deutsch** | [Français](../fr/install.md) | [Español](../es/install.md) | [Italiano](../it/install.md)

> **Hinweis:** Dies ist eine Übersetzung des [englischen Originals](../install.md) auf dem Stand von Commit `8fee5da7`. Bei Abweichungen oder Unklarheiten gilt das englische Original.

<!-- sf-translation-header-end -->

# Installation und Einrichtung

Diese Anleitung bringt eine frische Maschine zu einem funktionierenden StorageForge und holt dann Schritt für Schritt Hosts dazu. Sie behandelt:

- die Installation und die erste Anmeldung;
- das Scannen eines ersten Hosts und anschließend die Einrichtung von Lese- und Deploy-Zugang;
- die optionalen Teile: libvirt-Hosts, die Web-Konsole, Tailscale-Schlüssel, Alarme, Backups und Remote-Knoten;
- den Betrieb ohne Docker, das Upgrade und das Entfernen.

Zu jedem Schritt steht dabei, wie Sie prüfen, ob er funktioniert hat. [Erste Schritte](getting-started.md) ist die Kurzfassung desselben Wegs.

StorageForge ist für ein LAN gedacht, hinter seinem eigenen TLS-Proxy. Veröffentlichen Sie es nicht im Internet. Der einzige Teil, der dorthin zeigen darf, ist der optionale [Tunnel für Remote-Knoten](../remote-nodes.md).

## 1. Was Sie brauchen

### Die StorageForge-Maschine

Eine beliebige Linux-Maschine, die dauerhaft läuft: ein kleiner Server, eine VM oder ein NAS, das Container ausführt.

| Benötigt | Hinweise |
| :--- | :--- |
| Docker Engine mit Compose v2 | `docker compose version` gibt v2.x aus |
| CPU, Arbeitsspeicher und Festplatte | Der Index wächst mit der Zahl der gescannten Dateien, und seine Backups liegen daneben. Große Indizes (Millionen von Dateien) brauchen mehr Arbeitsspeicher und eine schnelle Festplatte; siehe [PostgreSQL](#postgresql) |
| Git | Zum Holen des Codes und für Upgrades |
| Eine feste Adresse oder ein DNS-Name | Hosts melden sich dorthin zurück, und das Zertifikat nennt sie |

Sie muss jeden Host auf dessen SSH-Port erreichen. Die Web-Oberfläche wird auf Port 8443 bereitgestellt.

### Die zu scannenden Hosts

Jeder Host braucht:

- **Linux mit einem SSH-Server und einer Anmeldung per Schlüssel.** Zum Scannen wird nichts installiert: Es nutzt `find`, `findmnt`, `lsblk` und `df`, und wenn vorhanden auch `zpool`, `btrfs`, `lvs`, `git`, `docker` oder `podman`.
- **Damit Pläne und Deployments ihn ändern können:** `bash`, `sudo`, `flock`, systemd und OpenSSH 8.1 oder neuer. Alpine lässt sich scannen, aber nicht als Deployment-Ziel nutzen, weil es weder bash noch systemd hat.

[Zielhosts](../target-hosts.md) listet auf, was jede Art von Schritt braucht.

## 2. Installation

### Den Code holen

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11                                           # a release; main is the latest
```

### Einstellungen vor dem ersten Start festlegen

Legen Sie Einstellungen in einer Datei `.env` neben `docker-compose.yml` ab. Alle sind optional. Diese lohnt es sich jetzt zu entscheiden:

```bash
# .env
STORAGEFORGE_TLS_NAMES=storageforge.lan,10.0.20.10     # extra names and addresses for the self-signed certificate
STORAGEFORGE_HTTPS_PORT=8443                           # the port the web UI is published on
# STORAGEFORGE_HTTPS_BIND=127.0.0.1                    # only this machine, for a reverse proxy in front
# STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf           # refuse browsers and hosts without post-quantum key exchange
STORAGEFORGE_SCAN_INTERVAL=6h                          # rescan bound hosts this often (90m, 6h, 1d)
```

- **Der Proxy bietet zuerst einen Post-Quanten-Schlüsselaustausch an** und akzeptiert weiterhin einfaches X25519 von älteren Browsern und Hosts sowie P-384 oder P-256 von Hosts im FIPS-Modus, die kein X25519 haben; jeder solche Fall wird als klassisch protokolliert. `nginx-pq-only.conf` weist diese ab; [Post-Quanten-TLS](../operations.md#post-quantum-tls) sagt, welche Clients dabei außen vor bleiben und wie Sie Ihre vorher prüfen.
- **Das Zertifikat wird beim ersten Start erzeugt.** Es nennt den Hostnamen und die Hauptadresse der Maschine sowie `STORAGEFORGE_TLS_NAMES` – setzen Sie das also vorher. Um stattdessen ein eigenes Zertifikat zu verwenden, siehe [Zertifikate](../operations.md#certificates).
- **Alle anderen Einstellungen** stehen unter [Betrieb → Konfiguration](../operations.md#configuration).

### Starten

```bash
docker compose up -d --build
docker compose ps
```

Der erste Start führt den einmaligen Dienst `init-secrets` aus, der sich danach beendet. Er erzeugt drei Dinge, jeweils in einem Docker-Volume:

- das Vault-Secret, das den verschlüsselten Schlüssel-Vault entsperrt;
- das Session-Secret;
- das selbstsignierte Zertifikat.

Auf dem Host ist dafür nichts nötig, sodass ein Stack-Manager wie Portainer oder Dockge den Ordner unverändert ausrollen kann.

**Aus einem Git-Stack in Dockhand oder Komodo** (oder Portainer): Richten Sie den Stack auf das Repository aus und setzen Sie:

| Feld | Wert |
|---|---|
| Repository | `https://github.com/Cy3brnetics/StorageForge` |
| Branch | `main` oder der Branch, den Sie betreiben möchten |
| Compose file path | `storageforge-indexer/docker-compose.yml` |
| Context directory | `./storageforge-indexer/` |
| Build images on deploy | an (`--build`): Die Images werden aus dem Repository gebaut, nicht heruntergeladen |

- **Einstellungen** kommen in die Umgebungsvariablen des Stacks, nicht in eine `.env`-Datei: Das Werkzeug hat nur das Repository. [`.env.example`](../../storageforge-indexer/.env.example) listet sie alle auf.
- **Geplante Synchronisierung und Webhooks** rollen bei jedem Push auf den Branch neu aus. Lassen Sie sie auf `main` also aus, es sei denn, Sie möchten jeden Commit haben; bei jeder neuen Version läuft eine Migration.
- **Die `docker compose exec …`-Befehle unten** laufen vom Docker-Host aus als `docker exec storageforge-storageforge-1 …` (mit `-it`, wo eine Eingabe abgefragt wird) oder im Terminal des Werkzeugs für den Container `storageforge`. Der Stack nennt sein Projekt `storageforge`; benennt das Werkzeug es stattdessen nach dem Stack, verwenden Sie diesen Namen.

**Es hat funktioniert, wenn** `docker compose ps` `storageforge` und `proxy` als laufend und gesund (healthy) zeigt und `init-secrets` mit 0 beendet wurde. Um die Anwendung selbst zu fragen:

```bash
docker compose exec storageforge storageforge-index healthcheck
```

### Jetzt das Vault-Secret sichern

Ohne das Vault-Secret sind der Vault und jeder SSH-Schlüssel darin verloren. Backups enthalten es nie, und `docker compose down -v` löscht es. Kopieren Sie es an einen Ort, der nicht diese Maschine ist, etwa in einen Passwortmanager:

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

### Den ersten Admin anlegen

Entweder:

```bash
docker compose exec storageforge storageforge-index user add admin     # prompts for a password, 12 characters or more
```

oder benennen Sie den Standort und lassen Sie sich stattdessen einen Einmal-Link geben, sodass auf dem Server kein Passwort eingetippt wird:

```bash
docker compose exec storageforge storageforge-index site init --name home
# First admin, once and within 3 days: https://<this machine>/enroll#...
```

`site init` stellt außerdem den Vault so ein, dass er nur darin erzeugte Schlüssel annimmt. Siehe [Einen neuen Standort anlegen](../operations.md#starting-a-new-site).

### Anmelden

Öffnen Sie `https://<this machine>:8443`. Der Browser warnt beim ersten Mal vor dem Zertifikat. Vergleichen Sie, bevor Sie es akzeptieren, seinen Fingerabdruck mit dem, den der Stack ausgegeben hat:

```bash
docker compose logs init-secrets | grep -i fingerprint
```

Melden Sie sich als `admin` an. Weitere Personen fügen Sie im Panel **Audit** hinzu (Konten, Einladungslinks und Rollen), jeweils mit der Rolle, die sie brauchen. Siehe [Administration](../features/administration.md#accounts-and-sign-in).

## 3. Ihr erster Host

Diese Schritte gelten für einen Host, `nas-02` unter `10.0.20.5`. Für eine ganze Flotte funktionieren sie genauso: Binden Sie einen Schlüssel an ein Netz statt an eine einzelne Adresse.

### Ein Scan-Konto auf dem Host anlegen

Auf dem Host, als root. Das Konto braucht kein Passwort und kein sudo:

```bash
useradd --system --create-home --shell /bin/bash scan
install -d -m 0700 -o scan -g scan ~scan/.ssh
```

### Einen Schlüssel im Vault erzeugen und auf den Host bringen

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Das gibt den öffentlichen Schlüssel aus. Dann entweder:

- **Hängen Sie ihn an `~scan/.ssh/authorized_keys` des Hosts an** (Modus 0600, Eigentümer `scan`).
- **Nutzen Sie Keys → Install on a host** in der Web-Oberfläche. Das fragt einmal nach dem Passwort dieses Kontos, bestätigt vorher mit Ihnen den Host-Schlüssel, installiert den Schlüssel und prüft, dass die Anmeldung damit klappt.

### Binden und scannen

Eine Bindung legt fest, welche Hosts ein Schlüssel erreichen darf und mit welcher Anmeldung. Sie kann einen einzelnen Host, ein Glob-Muster oder einen CIDR-Bereich nennen:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Der erste Scan pinnt den SSH-Schlüssel des Hosts. Ein Schlüssel, der sich später ändert, wird abgewiesen, bis ein Mensch ihn bestätigt.

**Es hat funktioniert, wenn:**

- Der Scan mit `ok` und einer Dateianzahl endet.
- Der Host unter **Topology** erscheint, mit seinen Festplatten, Dateisystemen und Mounts.
- Eine Suche nach einem Dateinamen, von dem Sie wissen, dass er dort liegt, ihn findet.

Gebundene Hosts werden im Abstand von `STORAGEFORGE_SCAN_INTERVAL` erneut gescannt. Sie können auch unter **Scans** in der Web-Oberfläche scannen.

### Lesenden Scan-Zugang einrichten

Ein normales Konto sieht nur, was es lesen darf; Ordner anderer Benutzer erscheinen daher als nicht lesbar. Lesender Scan-Zugang lässt den Scan alles lesen, ohne root zu sein, und erzeugt den Schlüssel, mit dem der Host seine Scans signiert. Das Scan-Konto bekommt dafür Kopien von `find` und `sha256sum`, die jede Datei lesen können und sonst nichts. Entweder:

- **Access → Set up read-only access** in der Web-Oberfläche. Das bittet Sie, den Host-Schlüssel zu bestätigen, und nimmt dann ein sudo-Passwort für genau diese eine Sitzung entgegen: das des Scan-Kontos oder das eines Admins.
- **Von Hand,** von einer Maschine aus, von der Sie auf dem Host sudo nutzen können:

```bash
docker compose exec -T storageforge storageforge-index access script --host 10.0.20.5 | ssh admin@10.0.20.5 sudo sh
```

Das Skript braucht `setcap` (`libcap2-bin` unter Debian und Ubuntu, `libcap` unter Fedora und RHEL).

**Es hat funktioniert, wenn** der nächste Scan keine unlesbaren Ordner mehr findet und `storageforge-index access signing` den letzten Scan des Hosts als signiert zeigt. Siehe [Scannen](../scanning-and-search.md#unreadable-folders-and-read-only-access).

### Deploy-Zugang einrichten

Bis hierher liest StorageForge nur. Damit es Pläne, Jobs, Freigaben und Aufgaben auf dem Host ausführen kann, richten Sie einmalig den Deploy-Zugang ein. Das erzeugt:

- ein Konto `storageforge-deploy` ohne Passwort;
- einen Runner, `storageforge-run`, der nur Skripte ausführt, die StorageForge in den letzten zehn Minuten signiert hat, und jedes nur einmal;
- eine sudoers-Regel für diesen Runner und nichts anderes.

Entweder:

- **Deploy → Set up…** in der Web-Oberfläche, mit einem sudo-Passwort für genau diese eine Sitzung. StorageForge bindet dann seinen Deploy-Schlüssel und weist nach, dass ein signierter Lauf funktioniert.
- **Von Hand:**

```bash
docker compose exec storageforge storageforge-index deploy setup-script > setup.sh
scp setup.sh admin@10.0.20.5: && ssh -t admin@10.0.20.5 sudo bash setup.sh
```

Drücken Sie dann im Deploy-Panel auf **I ran it: test**.

**Es hat funktioniert, wenn** der Host unter **Deploy** als `ready` erscheint. Jedes Deployment berichtet zuerst und ändert erst etwas, wenn Sie es anwenden. Siehe [Deployments](../deployments.md#setting-up-deploy-access).

### Den Docker-Host selbst scannen

Verbindungen vom Container zu der Maschine, auf der er läuft, kommen über die Bridge `br-sforge` an, nicht aus dem LAN. Eine Firewall, die SSH nur aus dem LAN erlaubt, verwirft sie, und diese Scans laufen in einen Timeout. Mit ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## 4. Optionale Teile

### libvirt-Hosts und VMs

Ein Host mit libvirt und Deploy-Zugang wird alle 6 Stunden vermessen, oder sofort über **Infrastructure → Measure now**. Seine VMs, Snapshots, Netze und Pools erscheinen dann unter **Infrastructure → Workloads**. Von dort aus können Sie:

- einen Snapshot einer VM anlegen, sie ändern, sie auf einen anderen libvirt-Host kopieren oder eine aus einem Cloud-Image erzeugen;
- die Netze und Pools des Hosts ändern.

Jede dieser Aktionen ist ein Planschritt. Siehe [VMs auf libvirt](../vms.md).

Für Snapshots, die vorher die Dateisysteme einer VM einfrieren, installieren Sie `qemu-guest-agent` im Gast. VMs, die mit **Create a VM here…** angelegt werden, erledigen das, wenn **Install the guest agent** angehakt ist.

### Die Web-Konsole

Ein Terminal im Browser auf einem Host oder einer VM: per SSH über LAN oder Tailscale oder über die serielle Konsole einer VM.

1. **Binden Sie einen eigenen Schlüssel dafür,** getrennt vom Scan-Schlüssel, für das Konto, in dem sich das Terminal öffnet:

```bash
docker compose exec storageforge storageforge-index vault bind --key ops --host 10.0.20.5 --user admin --actions console
```

2. **Geben Sie `console.open` nur denen, die es brauchen.** Admins haben es. Jede Sitzung fragt erneut nach dem Passwort.
3. **Um Aufzeichnungen aufzubewahren,** schalten Sie die Aufzeichnung im Admin-Panel der Konsolenseite ein. Bis dahin ist sie aus; Öffnen und Schließen jeder Sitzung stehen so oder so im Audit-Log.

Siehe [Konsole](../console.md).

### Tailscale

**Der Stack in Ihrem Tailnet.** Geben Sie dem Stack einen Tailscale-Auth-Key, und er tritt Ihrem Tailnet selbst bei: Die Web-Oberfläche ist dann zusätzlich unter `https://storageforge.<your-tailnet>.ts.net` erreichbar, mit einem Zertifikat, dem Browser vertrauen, und StorageForge erreicht Hosts über deren Tailscale-Adresse (100.x) durch das Tailnet, während LAN-Hosts im LAN bleiben. Der Docker-Host braucht kein Tailscale.

1. Schalten Sie in der Tailscale-Admin-Konsole MagicDNS und HTTPS-Zertifikate ein und erzeugen Sie einen Auth-Key (wiederverwendbar ist nicht nötig: Der Knoten bleibt nach dem ersten Start im Volume `sf-tailscale` erhalten; versehen Sie ihn mit einem Tag, wenn Ihre ACLs Tags verwenden).
2. Geben Sie dem Stack den Schlüssel. Mit einem Deploy-Werkzeug, das nur das Repository kennt (Dockhand, Portainer, Komodo), setzen Sie `STORAGEFORGE_TS_AUTHKEY=tskey-auth-…` in der Umgebung des Stacks, rollen einmal aus, entfernen die Variable dann und rollen erneut aus: Der Knoten bleibt im Volume `sf-tailscale` erhalten, und `docker inspect` zeigt den Schlüssel, solange er gesetzt ist. Wo Compose auf dem Docker-Host läuft, ist eine nur für root lesbare Datei besser:

   ```bash
   sudo install -m 0600 /dev/stdin /etc/storageforge/ts-authkey <<<'tskey-auth-…'
   echo 'STORAGEFORGE_TS_AUTHKEY_FILE=/etc/storageforge/ts-authkey' >> .env
   docker compose up -d
   ```

   `STORAGEFORGE_TS_HOSTNAME` ändert den Namen (Standard `storageforge`).
3. `docker compose logs tailscale` sagt, wo die Oberfläche erreichbar ist oder warum nicht. Ohne Schlüssel tritt der Container nirgends bei und wartet.

**Mit dem Installationsskript.** `install.sh` erledigt die Schritte 2 und 3: die Frage Tailscale, oder ohne Fragen `--tailscale-authkey-file DATEI` (eine Datei von Ihnen oder root mit Modus 0600) bzw. `STORAGEFORGE_TS_AUTHKEY`, dazu `--tailscale-hostname NAME` und `--no-tailscale`. Der Schlüssel landet in `DIR/secrets/ts-authkey` (0600, root gehörend), nie in `.env`, und die letzten Schritte nennen die Adresse im Tailnet. Alle Antworten auf einmal nimmt `--answers DATEI` (`KEY=VALUE`-Zeilen, ohne Passwörter oder Schlüssel). Ein Name (`--tailscale-hostname`) ohne Schlüssel tritt nirgends bei: eine neue Installation bricht dann ab. `STORAGEFORGE_TS_AUTHKEY` hat Vorrang vor `tailscale_authkey_file` aus der Antwortdatei, `--tailscale-authkey-file` vor beiden. Mit dem Anmeldedienst meldet man sich auch an der Tailnet-Adresse (`ts.net`) an: Das Installationsskript liest den Namen, den der Knoten meldet, schreibt ihn als `STORAGEFORGE_TS_DOMAIN` in `.env` und nennt in den letzten Schritten beide Adressen. Weitere Anmeldenamen auf demselben Port nimmt `--auth-domains LISTE` (`auth_domains` in der Antwortdatei, `STORAGEFORGE_AUTH_DOMAINS`). Jeder Name hat seine eigene Sitzung, mit denselben Konten. Der Tailnet-Name gilt nur über den Tailscale-Container, nie am LAN-Port, und solange `.env` einen anderen Namen nennt als den des Knotens, stellt der Container die Weboberfläche im Tailnet nicht bereit. Einzelheiten im [englischen Original](../install.md#an-answers-file).

Was es tut und was nicht:

- Es läuft in einem Container `tailscale`, der sich das Netzwerk mit dem Server teilt, so wie der Tunnel für Remote-Knoten. Nur dieser Container hat `NET_ADMIN`; der Server behält keine solche Berechtigung. Er übernimmt keine Subnetz-Routen, keinen Exit-Node und kein Tailnet-DNS, sodass ein Host im LAN auf LAN-Weg erreicht wird und die Compose-eigenen Namen weiter funktionieren. Fügen Sie Tailnet-Hosts über ihre 100.x-Adresse hinzu: Tailnet-Namen werden innerhalb des Stacks nicht aufgelöst.
- Aus dem Tailnet kommt nur die Web-Oberfläche herein. Eine Chain auf `tailscale0` verwirft alles andere, etwa den eigenen unverschlüsselten HTTP-Port des Servers. Wer die Oberfläche überhaupt öffnen darf, regeln zuerst die ACLs Ihres Tailnets, danach die Anmeldung von StorageForge.
- Die Oberfläche wird weiterhin im LAN auf Port 8443 bereitgestellt. `STORAGEFORGE_HTTPS_BIND=127.0.0.1` beschränkt sie auf diese Maschine und das Tailnet.
- Wer über das Tailnet hereinkommt, wird unter der eigenen Adresse des Servers protokolliert und ratenbegrenzt, da die Tailnet-Verbindung den Proxy von innerhalb des Stacks erreicht. Die Anmeldelimits pro Konto gelten weiterhin.
- Mit `docker/egress-firewall.sh` verlässt Tailnet-Verkehr den Host per UDP: Fügen Sie `41641/udp 3478/udp` zu `STORAGEFORGE_EGRESS_PORTS` hinzu, um direkte Verbindungen zu ermöglichen; andernfalls weicht er auf die Relays von Tailscale über 443 aus.
- Um das Tailnet zu verlassen, entfernen Sie den Knoten in der Admin-Konsole, dann `docker compose down` und `docker volume rm storageforge_sf-tailscale`.

**Verwaltete Hosts einem Tailnet hinzufügen.** Um Hosts per Planschritt einem Tailnet beitreten zu lassen, legen Sie den Auth-Key in den Vault statt in einen Plan:

```bash
docker compose exec -T storageforge storageforge-index vault secret-add tailscale-key < key.txt     # one line: the auth key
```

Fügen Sie dann einem Plan einen Schritt **Join a tailnet** hinzu. Siehe [Secrets für Planschritte](../security.md#secrets-for-plan-steps).

### Alarme

Setzen Sie unter **Deploy → Reporting and alerts**:

- **Report URL:** die Adresse, über die Hosts Job-Läufe zurückmelden, etwa `https://storageforge.lan:8443`.
- **Alert channel:** ntfy, Gotify oder ein Webhook.

Drücken Sie dann auf **Test**. Siehe [Berichte, Alarme und Drift](../deployments.md#reporting-alerts-and-drift).

### Backups von StorageForge selbst

Ein Backup des Wesentlichen läuft jede Nacht um 03:00 in das Volume `backups`, und die neuesten 14 werden aufbewahrt. Kopieren Sie sie von der Maschine weg, zusammen mit dem gesicherten Vault-Secret. Die Wiederherstellung steht unter [Betrieb → Backups](../operations.md#backups), ein vollständiger Neuaufbau an anderer Stelle unter [Notfallwiederherstellung](../disaster-recovery.md).

### Remote-Knoten

Für Hosts, die StorageForge nicht direkt erreicht, etwa einen hinter NAT, baut ein Knoten vor Ort die Verbindung nach außen über einen Tunnel auf. Siehe [Remote-Knoten](../remote-nodes.md).

### PostgreSQL

SQLite ist der Standard und passt für die meisten Standorte. Für sehr große Indizes bauen Sie mit `--build-arg EXTRAS=postgres` und setzen `STORAGEFORGE_DB=postgresql://user@host/storageforge`. Mit Docker erledigt das Overlay beides und fügt einen PostgreSQL-Container hinzu:

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Geben Sie danach jedem `docker compose`-Befehl beide Dateien mit. Siehe [Betrieb → PostgreSQL](../operations.md#postgresql).

## 5. Ohne Docker

Für die Entwicklung oder eine Maschine ohne Docker. Sie brauchen Python 3.10 oder neuer und den OpenSSH-Client, **9.0 oder neuer**. Jede SSH-Verbindung, die StorageForge öffnet, verwendet [Post-Quanten-Schlüsselaustausch](../security.md#post-quantum-key-exchange): 8.5 ist das Minimum (es hat `sntrup761x25519`), 9.9 bringt `mlkem768x25519` dazu, und RHEL 8 (8.0), Ubuntu 20.04 (8.2) und Debian 11 (8.4) haben keines von beiden. Unter der Standardrichtlinie `strict` verweigert ein älterer Client jede Verbindung zu jedem Host, und `serve` weist beim Start mit einer Warnung darauf hin. Aktualisieren Sie dort OpenSSH, oder verwenden Sie das Docker-Image, das 10.6p1 mitbringt.

```bash
cd StorageForge/storageforge-indexer
python3 -m venv .venv && . .venv/bin/activate
pip install .                                                   # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"   # keep it: it unlocks the vault
export STORAGEFORGE_SESSION_SECRET="$(openssl rand -base64 48)"
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

- **Anmelden** setzt einen Proxy davor voraus, der einen Anmeldedienst fragt, `Remote-User` und `Remote-Groups` selbst setzt und das Secret des Proxys mitsendet (unten). Ohne Proxy davor ist niemand angemeldet, und `serve` sagt das beim Start.
- **Die Datenbank** liegt unter `~/.local/share/storageforge/index.db`.
- **Das Session-Secret:** Ohne `STORAGEFORGE_SESSION_SECRET` werden bei jedem Neustart alle abgemeldet.
- **Unverschlüsseltes HTTP** ist nur auf Loopback in Ordnung. Für alles andere schalten Sie einen TLS-Proxy davor und setzen `STORAGEFORGE_COOKIE_SECURE=1`, `STORAGEFORGE_PROXY_HOPS=1` und `STORAGEFORGE_PROXY_HOST` auf die Adresse des Proxys (`127.0.0.1`, wenn er auf derselben Maschine läuft), damit sonst niemand eine Client-Adresse vortäuschen kann.
- **Der TLS-Schlüsselaustausch jeder Sitzung** (das Post-Quanten-Abzeichen in der Seitenleiste, das Anmelde-Audit, die nach der Gruppe ihrer Berichte aufgelisteten Hosts) ist nur bekannt, wenn Ihr Proxy `X-SF-TLS-Group` und `X-SF-TLS-Protocol` selbst setzt und Sie `STORAGEFORGE_PROXY_TLS_HEADERS=1` setzen. Für nginx sind das zwei `proxy_set_header`-Zeilen, beschrieben unter [Post-Quanten-TLS](../operations.md#post-quantum-tls). Ohne sie erscheint er als „not known“ – genau das, was Sie bei einem Proxy wollen, der die eigenen Header eines Clients einfach durchreicht.

### Der Proxy davor und sein Secret

Die App glaubt, wer angemeldet ist (`Remote-User`, `Remote-Groups`), nur einem Proxy, dem sie vertraut, und **vertraut standardmäßig keinem**. Auf einer Maschine erreicht der Proxy die App über Loopback, das jedes andere Programm dort ebenso nutzen kann. Deshalb weist sich der Proxy zusätzlich mit einem Secret aus, das er in `X-SF-Proxy-Auth` mitsendet. Ohne dieses Secret weigert sich `serve`, Loopback zu vertrauen, und sagt das beim Start ([Sicherheit](../security.md#the-sign-in-proxy)). Erzeugen Sie das Secret einmal, als das Konto, unter dem StorageForge läuft, geben Sie nginx die Zeile, die es mitsendet, und starten Sie die App mit dem Proxy und dem Secret:

```bash
install -d -m 0700 ~/.config/storageforge
openssl rand -base64 48 | tr -d '\n' > ~/.config/storageforge/proxy_auth && chmod 0600 ~/.config/storageforge/proxy_auth
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/nginx/storageforge-proxy-auth.conf
export STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_COOKIE_SECURE=1
export STORAGEFORGE_AUTH_PROXY_SECRET_FILE=~/.config/storageforge/proxy_auth
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Die vollständigen Konfigurationen für nginx und Caddy, und die Alternative über einen Unix-Socket (`serve --listen unix:PATH`), stehen in der englischen Fassung: [The proxy in front, and its secret](../install.md#the-proxy-in-front-and-its-secret).

## 6. Upgrade

```bash
cd StorageForge/storageforge-indexer
git fetch --tags && git checkout v0.6.11          # the release you want
docker compose up -d --build
```

- **Lesen Sie vor einem Upgrade** dessen *Upgrade notes* im [Changelog](../../CHANGELOG.md). Manche verlangen, das Zugangsskript eines Hosts erneut auszuführen.
- **Migrationen** laufen beim Start, und die Web-Oberfläche ist währenddessen nicht verfügbar.
- **Um über Releases informiert zu werden oder sie installieren zu lassen,** siehe [Updates](../operations.md#updates).
- **Images** sind nach Version getaggt, daher erzeugt `--build` die neuen.

## 7. Entfernen

- **Von jedem Host** entfernen Sie zuerst den Deploy-Zugang: **Deploy → Remove** oder das Skript mit `--remove` ausführen. Entfernen Sie dann den lesenden Zugang (`access script --remove`) und das Scan-Konto.
- **Von der StorageForge-Maschine:**

```bash
docker compose down        # keeps the volumes: the index, the vault and its secret
docker compose down -v     # also deletes them, with no way back
```

## Wenn etwas nicht funktioniert

[Fehlerbehebung](../troubleshooting.md) behandelt:

- den Start: ein gesperrter Vault, die Zertifikatswarnung, nicht importierte Schlüssel;
- das Scannen: ein nicht passender Host-Schlüssel, unlesbare Ordner, der Löschschutz;
- Pläne und Deployments: das erneut abgefragte Passwort, ein Plan, der bereits läuft.

`docker compose logs storageforge` zeigt das Log des Servers selbst. Die Host-Seite jedes Deployments steht in `/var/log/storageforge/` auf dem jeweiligen Host.
