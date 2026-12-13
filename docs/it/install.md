[English](../install.md) | [Deutsch](../de/install.md) | [Français](../fr/install.md) | [Español](../es/install.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](../install.md) al commit `8fee5da7`. In caso di discrepanze, fa fede la versione inglese.

# Installazione e configurazione

Questa guida porta una macchina appena installata fino a uno StorageForge funzionante, poi aggiunge gli host un passo alla volta. Tratta:

- l'installazione e il primo accesso;
- la scansione di un primo host, poi la concessione dell'accesso in sola lettura e dell'accesso di deploy;
- i componenti opzionali: host libvirt, la console web, le chiavi Tailscale, gli avvisi, i backup e i nodi remoti;
- l'esecuzione senza Docker, l'aggiornamento e la rimozione.

Ogni passo indica come verificare che sia andato a buon fine. [Primi passi](getting-started.md) è la versione breve dello stesso percorso.

StorageForge è pensato per una LAN, dietro il proprio proxy TLS. Non pubblicarlo su internet. L'unico componente che può essere esposto è il [tunnel per i nodi remoti](../remote-nodes.md), opzionale.

## 1. Che cosa serve

### La macchina StorageForge

Qualsiasi macchina Linux che resti accesa: un piccolo server, una VM o un NAS che esegue container.

| Requisito | Note |
| :--- | :--- |
| Docker Engine con Compose v2 | `docker compose version` stampa v2.x |
| CPU, memoria e disco | L'indice cresce con il numero di file scansionati, e i suoi backup risiedono accanto a esso. Gli indici di grandi dimensioni (milioni di file) richiedono più memoria e un disco veloce; vedere [PostgreSQL](#postgresql) |
| Git | Per scaricare il codice e per aggiornare |
| Un indirizzo fisso o un nome DNS | Gli host vi inviano i propri resoconti, e il suo certificato lo riporta |

Deve poter raggiungere ogni host sulla sua porta SSH. La web UI è servita sulla porta 8443.

### Gli host da scansionare

Ogni host deve avere:

- **Linux, con un server SSH e un accesso tramite chiave.** Per la scansione non si installa nulla: usa `find`, `findmnt`, `lsblk` e `df`, e `zpool`, `btrfs`, `lvs`, `git`, `docker` o `podman` se presenti.
- **Per essere modificato da piani e deploy:** `bash`, `sudo`, `flock`, systemd e OpenSSH 8.1 o successivo. Alpine può essere scansionato ma non può ricevere deploy, perché non ha bash né systemd.

[Target hosts](../target-hosts.md) elenca che cosa richiede ogni tipo di passo.

## 2. Installazione

### Scaricare il codice

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11                                           # a release; main is the latest
```

### Scegliere le impostazioni prima del primo avvio

Mettere le impostazioni in un file `.env` accanto a `docker-compose.yml`. Sono tutte opzionali. Quelle su cui conviene decidere subito:

```bash
# .env
STORAGEFORGE_TLS_NAMES=storageforge.lan,10.0.20.10     # extra names and addresses for the self-signed certificate
STORAGEFORGE_HTTPS_PORT=8443                           # the port the web UI is published on
# STORAGEFORGE_HTTPS_BIND=127.0.0.1                    # only this machine, for a reverse proxy in front
# STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf           # refuse browsers and hosts without post-quantum key exchange
STORAGEFORGE_SCAN_INTERVAL=6h                          # rescan bound hosts this often (90m, 6h, 1d)
```

- **Il proxy propone per primo uno scambio di chiavi post-quantistico** e accetta comunque il semplice X25519 da browser e host più vecchi, e P-384 o P-256 da host in modalità FIPS privi di X25519, registrando ciascuno come classico. `nginx-pq-only.conf` li rifiuta; [Post-quantum TLS](../operations.md#post-quantum-tls) spiega quali client restano esclusi e come verificare prima i propri.
- **Il certificato viene creato al primo avvio.** Riporta l'hostname e l'indirizzo principale della macchina, più `STORAGEFORGE_TLS_NAMES`, quindi va impostato prima. Per usare invece un proprio certificato, vedere [Certificates](../operations.md#certificates).
- **Tutte le altre impostazioni** sono in [Operations → Configuration](../operations.md#configuration).

### Avviarlo

```bash
docker compose up -d --build
docker compose ps
```

Il primo avvio esegue il servizio una tantum `init-secrets`, che poi termina. Crea tre elementi, ciascuno in un volume Docker:

- il segreto del vault, che sblocca il vault cifrato delle chiavi;
- il segreto delle sessioni;
- il certificato autofirmato.

Per questo non serve nulla sull'host, quindi uno stack manager come Portainer o Dockge può distribuire la cartella così com'è.

**Da uno stack Git in Dockhand o Komodo** (o Portainer), puntare lo stack al repository e impostare:

| Campo | Valore |
|---|---|
| Repository | `https://github.com/Cy3brnetics/StorageForge` |
| Branch | `main`, oppure il branch che si vuole eseguire |
| Compose file path | `storageforge-indexer/docker-compose.yml` |
| Context directory | `./storageforge-indexer/` |
| Build images on deploy | attivo (`--build`): le immagini vengono compilate dal repository, non scaricate |

- **Le impostazioni** vanno nelle variabili d'ambiente dello stack, non in un file `.env`: lo strumento ha a disposizione solo il repository. [`.env.example`](../../storageforge-indexer/.env.example) le elenca tutte.
- **La sincronizzazione pianificata e i webhook** ridistribuiscono lo stack a ogni push sul branch, quindi conviene lasciarli disattivati su `main` a meno di volere ogni commit; a ogni nuova versione viene eseguita una migrazione.
- **I comandi `docker compose exec …` riportati più avanti** si eseguono dall'host Docker come `docker exec storageforge-storageforge-1 …` (con `-it` dove viene chiesto un input), oppure dal terminale dello strumento per il container `storageforge`. Lo stack chiama il proprio progetto `storageforge`; se lo strumento lo chiama invece con il nome dello stack, usare quel nome.

**Ha funzionato se** `docker compose ps` mostra `storageforge` e `proxy` in esecuzione e in stato healthy, e `init-secrets` è terminato con codice 0. Per interrogare l'applicazione stessa:

```bash
docker compose exec storageforge storageforge-index healthcheck
```

### Fare subito il backup del segreto del vault

Senza il segreto del vault, il vault e ogni chiave SSH che contiene vanno persi. I backup non lo contengono mai, e `docker compose down -v` lo elimina. Copiarlo in un luogo diverso da questa macchina, per esempio un password manager:

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

### Creare il primo amministratore

A scelta:

```bash
docker compose exec storageforge storageforge-index user add admin     # prompts for a password, 12 characters or more
```

oppure dare un nome al sito e ottenere invece un link monouso, così sul server non si digita alcuna password:

```bash
docker compose exec storageforge storageforge-index site init --name home
# First admin, once and within 3 days: https://<this machine>/enroll#...
```

`site init` imposta inoltre il vault in modo che accetti solo chiavi generate al suo interno. Vedere [Starting a new site](../operations.md#starting-a-new-site).

### Accedere

Aprire `https://<this machine>:8443`. La prima volta il browser avvisa riguardo al certificato. Prima di accettarlo, confrontarne l'impronta con quella stampata dallo stack:

```bash
docker compose logs init-secrets | grep -i fingerprint
```

Accedere come `admin`. Aggiungere altre persone dal pannello **Audit** (account, link di invito e ruoli), ciascuna con il ruolo di cui ha bisogno. Vedere [Administration](../features/administration.md#accounts-and-sign-in).

## 3. Il primo host

Questi passi riguardano un solo host, `nas-02` all'indirizzo `10.0.20.5`. Funzionano allo stesso modo per un intero parco: basta associare una chiave a una rete anziché a un singolo indirizzo.

### Creare un account di scansione sull'host

Sull'host, come root. L'account non ha bisogno né di password né di sudo:

```bash
useradd --system --create-home --shell /bin/bash scan
install -d -m 0700 -o scan -g scan ~scan/.ssh
```

### Creare una chiave nel vault e installarla sull'host

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Il comando stampa la chiave pubblica. Poi, a scelta:

- **Aggiungerla in fondo a `~scan/.ssh/authorized_keys` sull'host** (permessi 0600, proprietario `scan`).
- **Usare Keys → Install on a host** nella web UI. Chiede una volta la password di quell'account, fa prima confermare la chiave dell'host, installa la chiave e verifica che l'accesso tramite chiave funzioni.

### Associarla e scansionare

Un'associazione indica quali host una chiave può raggiungere, e con quale login. Può indicare un singolo host, un glob o un CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

La prima scansione vincola la chiave SSH dell'host. Una chiave che cambia in seguito viene rifiutata finché una persona non la conferma.

**Ha funzionato se:**

- La scansione termina con `ok` e un numero di file.
- L'host compare in **Topology**, con i suoi dischi, filesystem e mount.
- Cercando il nome di un file noto presente sull'host, lo si trova.

Gli host associati vengono riscansionati ogni `STORAGEFORGE_SCAN_INTERVAL`. Si può anche scansionare da **Scans** nella web UI.

### Concedere l'accesso di scansione in sola lettura

Un account normale vede solo ciò che ha il permesso di leggere, quindi le cartelle degli altri utenti risultano illeggibili. L'accesso di scansione in sola lettura permette alla scansione di leggere tutto senza essere root, e crea la chiave con cui l'host firma le proprie scansioni. Fornisce all'account di scansione copie di `find` e `sha256sum` in grado di leggere qualsiasi file e nulla di più. A scelta:

- **Access → Set up read-only access** nella web UI. Chiede di confermare la chiave dell'host, poi accetta una password sudo per quella sola sessione: quella dell'account di scansione o quella di un amministratore.
- **A mano,** da una macchina da cui si può usare sudo sull'host:

```bash
docker compose exec -T storageforge storageforge-index access script --host 10.0.20.5 | ssh admin@10.0.20.5 sudo sh
```

Lo script richiede `setcap` (`libcap2-bin` su Debian e Ubuntu, `libcap` su Fedora e RHEL).

**Ha funzionato se** la scansione successiva non trova cartelle illeggibili e `storageforge-index access signing` mostra l'ultima scansione dell'host come firmata. Vedere [Scanning](../scanning-and-search.md#unreadable-folders-and-read-only-access).

### Concedere l'accesso di deploy

Fin qui StorageForge si limita a leggere. Per permettergli di eseguire piani, job, condivisioni e attività sull'host, configurare una volta l'accesso di deploy. Questo crea:

- un account `storageforge-deploy` senza password;
- un runner, `storageforge-run`, che esegue solo script firmati da StorageForge negli ultimi dieci minuti, una volta ciascuno;
- una regola sudoers per quel runner e per nient'altro.

A scelta:

- **Deploy → Set up…** nella web UI, con una password sudo per quella sola sessione. StorageForge associa quindi la propria chiave di deploy e dimostra che un'esecuzione firmata funziona.
- **A mano:**

```bash
docker compose exec storageforge storageforge-index deploy setup-script > setup.sh
scp setup.sh admin@10.0.20.5: && ssh -t admin@10.0.20.5 sudo bash setup.sh
```

Poi premere **I ran it: test** nel pannello Deploy.

**Ha funzionato se** l'host risulta `ready` sotto **Deploy**. Ogni deploy prima fa un resoconto, e modifica qualcosa solo quando lo si applica. Vedere [Deployments](../deployments.md#setting-up-deploy-access).

### Scansionare l'host Docker stesso

Le connessioni dal container verso la macchina su cui gira arrivano sul bridge `br-sforge`, non dalla LAN. Un firewall che consente SSH solo dalla LAN le scarta, e quelle scansioni vanno in timeout. Con ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## 4. Componenti opzionali

### Host libvirt e VM

Un host che esegue libvirt e dispone dell'accesso di deploy viene misurato ogni 6 ore, oppure con **Infrastructure → Measure now**. Le sue VM, gli snapshot, le reti e i pool compaiono quindi sotto **Infrastructure → Workloads**. Da lì è possibile:

- fare uno snapshot di una VM, modificarla, copiarla su un altro host libvirt o crearne una da un'immagine cloud;
- modificare le reti e i pool dell'host.

Ognuna di queste operazioni è un passo di un piano. Vedere [VMs on libvirt](../vms.md).

Per snapshot che congelino prima i filesystem di una VM, installare `qemu-guest-agent` nel guest. Le VM create con **Create a VM here…** lo fanno quando è spuntato **Install the guest agent**.

### La console web

Un terminale nel browser su un host o una VM: via SSH tramite LAN o Tailscale, oppure la console seriale di una VM.

1. **Associare una chiave dedicata,** distinta dalla chiave di scansione, con l'account su cui si apre il terminale:

```bash
docker compose exec storageforge storageforge-index vault bind --key ops --host 10.0.20.5 --user admin --actions console
```

2. **Concedere `console.open` solo a chi ne ha bisogno.** Gli amministratori ce l'hanno. Ogni sessione chiede di nuovo la password.
3. **Per conservare le registrazioni,** attivare la registrazione nel pannello di amministrazione della pagina della console. Fino ad allora è disattivata, e l'apertura e la chiusura di ogni sessione finiscono comunque nel registro di audit.

Vedere [Console](../console.md).

### Tailscale

**Lo stack nella propria tailnet.** Fornendo allo stack una auth key di Tailscale, questo entra da solo nella tailnet: la web UI è allora raggiungibile anche su `https://storageforge.<your-tailnet>.ts.net` con un certificato riconosciuto dai browser, e StorageForge raggiunge gli host tramite il loro indirizzo Tailscale (100.x) attraverso la tailnet, mentre gli host della LAN restano sulla LAN. L'host Docker non ha bisogno di Tailscale.

1. Nella console di amministrazione di Tailscale, attivare MagicDNS e i certificati HTTPS, e creare una auth key (non serve che sia riutilizzabile: il nodo viene conservato nel volume `sf-tailscale` dopo il primo avvio; assegnarle un tag se le ACL usano i tag).
2. Fornire la chiave allo stack. Con uno strumento di deploy che ha a disposizione solo il repository (Dockhand, Portainer, Komodo), impostare `STORAGEFORGE_TS_AUTHKEY=tskey-auth-…` nell'ambiente dello stack, distribuire una volta, poi rimuoverla e distribuire di nuovo: il nodo resta conservato nel volume `sf-tailscale`, e `docker inspect` mostra la chiave finché è impostata. Dove compose gira sull'host Docker, è preferibile un file leggibile solo da root:

   ```bash
   sudo install -m 0600 /dev/stdin /etc/storageforge/ts-authkey <<<'tskey-auth-…'
   echo 'STORAGEFORGE_TS_AUTHKEY_FILE=/etc/storageforge/ts-authkey' >> .env
   docker compose up -d
   ```

   `STORAGEFORGE_TS_HOSTNAME` cambia il nome (predefinito `storageforge`).
3. `docker compose logs tailscale` indica dove si trova la UI, o perché non è disponibile. Senza una chiave il container non entra in nessuna rete e resta in attesa.

**Con l'installer.** `install.sh` esegue i passi 2 e 3: la domanda Tailscale oppure, senza domande, `--tailscale-authkey-file FILE` (un file proprio o di root con modo 0600) o `STORAGEFORGE_TS_AUTHKEY`, più `--tailscale-hostname NOME` e `--no-tailscale`. La chiave va in `DIR/secrets/ts-authkey` (0600, di root), mai in `.env`, e gli ultimi passi indicano l'indirizzo nella tailnet. `--answers FILE` prende tutte le risposte in una volta (righe `KEY=VALUE`, senza password né chiavi). Un nome (`--tailscale-hostname`) senza chiave non entra in nessuna tailnet: una nuova installazione si ferma. `STORAGEFORGE_TS_AUTHKEY` vince su `tailscale_authkey_file` del file di risposte, e `--tailscale-authkey-file` su entrambi. Con il servizio di accesso si accede anche all'indirizzo della tailnet (`ts.net`): l'installer legge il nome che il nodo comunica, lo scrive in `.env` come `STORAGEFORGE_TS_DOMAIN` e mostra entrambi gli indirizzi negli ultimi passi. Per altri nomi di accesso sulla stessa porta, `--auth-domains ELENCO` (`auth_domains` nel file delle risposte, `STORAGEFORGE_AUTH_DOMAINS`). Ogni nome ha la propria sessione, con gli stessi account. Il nome della tailnet è servito solo attraverso il container Tailscale, mai sulla porta della LAN, e finché `.env` indica un nome diverso da quello del nodo il container non serve l'interfaccia web nella tailnet. I dettagli sono nell'[originale inglese](../install.md#an-answers-file).

Che cosa fa e che cosa non fa:

- Gira in un container `tailscale` che condivide la rete del server, come fa il tunnel dei nodi remoti. Solo quel container possiede `NET_ADMIN`; il server non ne ha nessuna. Non accetta route di subnet, exit node né DNS della tailnet, quindi un host della LAN viene raggiunto tramite la LAN e i nomi propri di compose continuano a funzionare. Aggiungere gli host della tailnet tramite il loro indirizzo 100.x: i nomi della tailnet non vengono risolti all'interno dello stack.
- Dalla tailnet entra solo la web UI. Una catena su `tailscale0` scarta tutto il resto, come la porta HTTP in chiaro del server stesso. Chi può aprire la UI è stabilito prima dalle ACL della tailnet, poi dall'accesso a StorageForge.
- La UI resta servita sulla LAN sulla porta 8443. `STORAGEFORGE_HTTPS_BIND=127.0.0.1` la limita a questa macchina e alla tailnet.
- Chi entra tramite la tailnet viene registrato e sottoposto a rate limiting con l'indirizzo del server stesso, perché la connessione dalla tailnet raggiunge il proxy dall'interno dello stack. I limiti di accesso per account restano validi.
- Con `docker/egress-firewall.sh`, il traffico della tailnet esce via UDP: aggiungere `41641/udp 3478/udp` a `STORAGEFORGE_EGRESS_PORTS` per le connessioni dirette, altrimenti si ripiega sui relay di Tailscale sulla porta 443.
- Per uscire dalla tailnet, rimuovere il nodo nella console di amministrazione, poi eseguire `docker compose down` e `docker volume rm storageforge_sf-tailscale`.

**Aggiungere gli host gestiti a una tailnet.** Per far entrare gli host in una tailnet con un passo di un piano, conservare la auth key nel vault anziché in un piano:

```bash
docker compose exec -T storageforge storageforge-index vault secret-add tailscale-key < key.txt     # one line: the auth key
```

Poi aggiungere a un piano un passo **Join a tailnet**. Vedere [Secrets for plan steps](../security.md#secrets-for-plan-steps).

### Avvisi

Sotto **Deploy → Reporting and alerts**, impostare:

- **Report URL:** l'indirizzo che gli host usano per inviare i resoconti delle esecuzioni dei job, per esempio `https://storageforge.lan:8443`.
- **Alert channel:** ntfy, Gotify o un webhook.

Poi premere **Test**. Vedere [Reporting, alerts and drift](../deployments.md#reporting-alerts-and-drift).

### Backup di StorageForge stesso

Ogni notte alle 03:00 viene eseguito un backup degli elementi essenziali nel volume `backups`, e vengono conservati i 14 più recenti. Copiarli fuori dalla macchina, insieme al segreto del vault salvato in precedenza. Il ripristino è descritto in [Operations → Backups](../operations.md#backups), e una ricostruzione completa altrove in [Disaster recovery](../disaster-recovery.md).

### Nodi remoti

Per gli host che StorageForge non può raggiungere direttamente, come uno dietro NAT, un nodo su quel lato si connette in uscita tramite un tunnel. Vedere [Remote nodes](../remote-nodes.md).

### PostgreSQL

SQLite è il database predefinito ed è adatto alla maggior parte dei siti. Per indici molto grandi, compilare con `--build-arg EXTRAS=postgres` e impostare `STORAGEFORGE_DB=postgresql://user@host/storageforge`. Con Docker, l'overlay fa entrambe le cose e aggiunge un container PostgreSQL:

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Da quel momento passare entrambi i file a ogni comando `docker compose`. Vedere [Operations → PostgreSQL](../operations.md#postgresql).

## 5. Senza Docker

Per lo sviluppo, o per una macchina senza Docker. Servono Python 3.10 o successivo e il client OpenSSH, **9.0 o successivo**. Ogni connessione SSH aperta da StorageForge usa lo [scambio di chiavi post-quantistico](../security.md#post-quantum-key-exchange): la 8.5 è il minimo (dispone di `sntrup761x25519`), la 9.9 aggiunge `mlkem768x25519`, e RHEL 8 (8.0), Ubuntu 20.04 (8.2) e Debian 11 (8.4) non hanno né l'uno né l'altro. Con la policy predefinita `strict` un client più vecchio rifiuta ogni connessione, verso qualsiasi host, e `serve` lo segnala con un avviso all'avvio. In quel caso aggiornare OpenSSH, oppure usare l'immagine Docker, che include la 10.6p1.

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

- **L'accesso** richiede un proxy davanti che interroghi un servizio di accesso, imposti da sé `Remote-User` e `Remote-Groups` e invii il segreto del proxy (sotto). Senza nulla davanti, nessuno accede, e `serve` lo dice all'avvio.
- **Il database** è `~/.local/share/storageforge/index.db`.
- **Il segreto delle sessioni:** senza `STORAGEFORGE_SESSION_SECRET`, tutti vengono disconnessi a ogni riavvio.
- **Il semplice HTTP** va bene solo sull'interfaccia di loopback. In tutti gli altri casi, mettere davanti un proxy TLS e impostare `STORAGEFORGE_COOKIE_SECURE=1`, `STORAGEFORGE_PROXY_HOPS=1` e `STORAGEFORGE_PROXY_HOST` con l'indirizzo del proxy (`127.0.0.1` se gira sulla stessa macchina), così nient'altro può spacciarsi per un indirizzo client.
- **Lo scambio di chiavi TLS di ogni sessione** (il badge post-quantistico nella barra laterale, l'audit degli accessi, gli host elencati in base al gruppo dei loro resoconti) è noto solo quando il proxy imposta da sé `X-SF-TLS-Group` e `X-SF-TLS-Protocol` e si imposta `STORAGEFORGE_PROXY_TLS_HEADERS=1`. Per nginx si tratta di due righe `proxy_set_header`, in [Post-quantum TLS](../operations.md#post-quantum-tls). Senza di esse lo scambio risulta "not known", ed è proprio ciò che si vuole da un proxy che inoltra le intestazioni inviate dal client stesso.

### Il proxy davanti e il suo segreto

L'applicazione crede a chi ha effettuato l'accesso (`Remote-User`, `Remote-Groups`) solo da un proxy di cui si fida, e **per impostazione predefinita non si fida di nessuno**. Su una sola macchina il proxy raggiunge l'applicazione tramite loopback, che qualunque altro programma sulla macchina può usare, quindi il proxy dimostra anche chi è con un segreto che invia in `X-SF-Proxy-Auth`. Senza il segreto, `serve` si rifiuta di fidarsi del loopback e lo dice all'avvio ([Sicurezza](../security.md#the-sign-in-proxy)). Creare il segreto una volta, con l'account che esegue StorageForge, dare a nginx la riga che lo invia e avviare l'applicazione con il proxy e il segreto:

```bash
install -d -m 0700 ~/.config/storageforge
openssl rand -base64 48 | tr -d '\n' > ~/.config/storageforge/proxy_auth && chmod 0600 ~/.config/storageforge/proxy_auth
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/nginx/storageforge-proxy-auth.conf
export STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_COOKIE_SECURE=1
export STORAGEFORGE_AUTH_PROXY_SECRET_FILE=~/.config/storageforge/proxy_auth
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Le configurazioni complete per nginx e Caddy, e l'alternativa di un socket Unix (`serve --listen unix:PATH`), sono nella versione inglese: [The proxy in front, and its secret](../install.md#the-proxy-in-front-and-its-secret).

## 6. Aggiornamento

```bash
cd StorageForge/storageforge-indexer
git fetch --tags && git checkout v0.6.11          # the release you want
docker compose up -d --build
```

- **Prima di un aggiornamento,** leggere le relative *Upgrade notes* nel [changelog](../../CHANGELOG.md). Alcune chiedono di eseguire di nuovo lo script di accesso di un host.
- **Le migrazioni** vengono eseguite all'avvio, e la web UI non è disponibile mentre sono in corso.
- **Per essere avvisati delle nuove release, o farle installare automaticamente,** vedere [Updates](../operations.md#updates).
- **Le immagini** sono taggate per versione, quindi `--build` crea quelle nuove.

## 7. Rimozione

- **Da ogni host,** rimuovere prima l'accesso di deploy: **Deploy → Remove**, oppure eseguire lo script `--remove`. Poi rimuovere l'accesso in sola lettura (`access script --remove`) e l'account di scansione.
- **Dalla macchina StorageForge:**

```bash
docker compose down        # keeps the volumes: the index, the vault and its secret
docker compose down -v     # also deletes them, with no way back
```

## Quando qualcosa non funziona

[Troubleshooting](../troubleshooting.md) tratta:

- l'avvio: un vault bloccato, l'avviso sul certificato, chiavi non importate;
- la scansione: una chiave host non corrispondente, cartelle illeggibili, la protezione contro le cancellazioni;
- piani e deploy: la password richiesta di nuovo, un piano già in esecuzione.

`docker compose logs storageforge` mostra il log del server. Il lato host di ogni deploy si trova in `/var/log/storageforge/` su quell'host.
