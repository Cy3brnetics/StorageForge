[English](../getting-started.md) | [Deutsch](../de/getting-started.md) | [Français](../fr/getting-started.md) | [Español](../es/getting-started.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](../getting-started.md) al commit `8fee5da7`. In caso di discrepanze, fa fede la versione inglese.

# Primi passi

StorageForge gira come un container (l'applicazione) dietro un container nginx (TLS). Per lo sviluppo può anche essere eseguito direttamente con Python. Questa pagina è il percorso breve; [Installazione e configurazione](install.md) è la guida completa, passo per passo, con il modo di verificare che ogni passo sia andato a buon fine.

## Requisiti

**Sulla macchina StorageForge:** Docker con Compose v2, oppure Python 3.10+ con il client OpenSSH (`ssh`, `ssh-agent`, `ssh-add`, `ssh-keygen`), versione 9.0 o successiva: per impostazione predefinita StorageForge usa solo lo scambio di chiavi post-quantistico, che richiede almeno la 8.5 (`sntrup761x25519`; la 9.9 per `mlkem768x25519`). RHEL 8, Ubuntu 20.04 e Debian 11 includono versioni più vecchie, e con queste StorageForge non si connette a nulla finché OpenSSH non viene aggiornato.

**Sugli host da scansionare:** un server SSH e gli strumenti già presenti in un'installazione Linux: `find`, `findmnt`, `lsblk`, `df`. Usa anche `zpool`, `sha256sum`, `git`, `docker` o `podman` se presenti. Per la scansione non viene installato nulla. I deploy aggiungono un piccolo runner, descritto in [Deployments](../deployments.md).

## Installazione con Docker

Da `storageforge-indexer/`:

```bash
docker compose up -d --build
docker compose exec storageforge storageforge-index user add admin
```

Il primo deploy esegue il servizio una tantum `init-secrets`, che crea in volumi Docker il segreto del vault, il segreto delle sessioni e un certificato autofirmato, e poi termina. Non serve alcun passo sull'host, quindi uno stack manager può distribuire il repository così com'è. Il certificato riporta l'hostname e l'indirizzo principale dell'host; per aggiungerne altri, impostare `STORAGEFORGE_TLS_NAMES` prima del primo deploy. I segreti già presenti in `./secrets` vengono copiati anziché sostituiti.

Fare un backup del segreto del vault in un altro luogo: senza di esso il vault non può essere decifrato, e i backup non lo contengono mai. `docker compose down -v` lo elimina.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

Il secondo comando qui sopra chiede una password (almeno 12 caratteri). Aprire `https://<this machine>:8443`, accettare una volta il certificato (confrontando l'impronta in `docker compose logs init-secrets`) e accedere.

![Pagina di accesso](../images/login.jpg)

Il proxy ascolta su tutte le interfacce, così la LAN può raggiungerlo. Per limitarlo a questa sola macchina, impostare `STORAGEFORGE_HTTPS_BIND=127.0.0.1` in `.env`. StorageForge non è pensato per essere esposto su internet.

## Aggiungere una chiave e scansionare un host

Le chiavi risiedono nel vault cifrato. L'operazione si può fare dal pannello **Keys** della web UI, oppure dalla CLI:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Il comando stampa la chiave pubblica. Poi, a scelta:

- aggiungerla personalmente a `~scan/.ssh/authorized_keys` su ogni host, oppure
- usare **Keys → Install on a host**, che esegue `ssh-copy-id` una volta con la password dell'utente dell'host e poi verifica che l'accesso tramite chiave funzioni.

Associare la chiave agli host che può raggiungere. Un'associazione può indicare un singolo host, un glob o un CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Le scansioni si avviano anche da **Scans** nella web UI. Gli host associati vengono riscansionati ogni 6 ore per impostazione predefinita (`STORAGEFORGE_SCAN_INTERVAL`).

Per importare una chiave già esistente, passarla tramite pipe, così non viene mai scritta nel filesystem del container:

```bash
docker compose exec -T storageforge storageforge-index vault add --name nas --key-file - < ~/.ssh/id_ed25519
```

In alternativa, mettere i file delle chiavi in `./keys/` prima dell'avvio: l'entrypoint li importa uno per uno (il nome del file diventa il nome della chiave) da un mount in sola lettura. Il container li legge attraverso il gruppo dell'utente, quindi devono essere leggibili dal gruppo (`chmod 0640 keys/*`; eseguire una volta `docker/init-secrets.sh` per impostare `keys/` stessa a `0750`). Una chiave che non riesce a leggere viene indicata nel log (`docker compose logs storageforge`).

## Scansionare l'host Docker stesso

Le connessioni dal container verso il proprio host arrivano sul bridge `br-sforge`, non dalla LAN. Un firewall dell'host che consente SSH solo dalla LAN le scarta, e le scansioni falliscono con "Connection timed out". Con ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## Provare la demo

`examples/demo/demo.sh` esegue tutto da capo a fondo contro un container SSH di destinazione usa e getta, in un progetto compose separato su una rete propria. Genera una chiave del vault, la associa, scansiona la destinazione con i checksum, importa il progetto di esempio `atlas` e stampa le credenziali di accesso per `https://127.0.0.1:9443`.

```bash
examples/demo/demo.sh
```

## Senza Docker

```bash
pip install .                    # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"     # keep it; it unlocks the vault
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Il database predefinito è `~/.local/share/storageforge/index.db`. Senza `STORAGEFORGE_SESSION_SECRET`, le sessioni terminano a ogni riavvio del server. Il semplice HTTP va bene sull'interfaccia di loopback; in tutti gli altri casi mettere davanti un proxy TLS e impostare `STORAGEFORGE_COOKIE_SECURE=1` e `STORAGEFORGE_PROXY_HOPS=1`.

Si può scansionare anche senza vault, indicando un file di chiave sulla riga di comando:

```bash
storageforge-index scan --host nas-02 --user backup --key ~/.ssh/nas
storageforge-index scan --local                      # this machine, no SSH
```

> `--host localhost`, `127.0.0.1` o `::1` senza `--user` né `--key` scansionano anch'essi questa macchina senza SSH, e ignorano `--port`. Per raggiungere un server SSH su una porta di loopback, usare un altro nome o indirizzo. Vedere l'[audit](../audit-2026-10-29.md#cli).

## Passi successivi

- [Installazione e configurazione](install.md) prosegue da qui: accesso in sola lettura e di deploy, libvirt, la console, gli avvisi, i backup, l'aggiornamento.
- [Concetti](concepts.md) spiega come si combinano scansioni, progetti, piani e deploy.
- [Web UI](../web-ui.md) illustra le viste una per una.
