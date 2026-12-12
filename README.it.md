[English](README.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](README.md) al commit `8fee5da7`; introduzione, licenza e «A che punto è» seguono il commit `2405b95`. In caso di discrepanze, fa fede la versione inglese.

# StorageForge

**Il control plane self-hosted per homelab e piccole imprese.** Vedere, pianificare e modificare i propri server Linux da un unico punto: storage, rete, backup e workload, da un controller che gira sul proprio hardware.

StorageForge si collega alle macchine via SSH, tiene un indice di ciò che contiene ciascuna e trasforma ogni modifica in un piano che si legge prima che venga eseguito: condivisioni, pool, backup, regole firewall, reti WireGuard, container e VM. Per essere scansionato un host non ha bisogno di nulla di installato. Ciò che StorageForge configura appartiene all'host: continua a funzionare quando il controller è spento, e funziona ancora anche se il controller sparisse per sempre.

![Vista topologia](docs/images/topology.jpg)

## In che cosa crede

**Libertà e controllo sulle proprie macchine e sui propri dati.** È lo scopo di ogni progetto dello stesso autore, e ne discende l'obiettivo principale di StorageForge: essere il più universale possibile, senza legarsi a nessun sistema in particolare. Funziona con ciò che già usate: distribuzioni Linux (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), filesystem e gestori di volumi (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hypervisor e appliance di storage (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker e Podman, e apparati di rete (RouterOS, OpenWrt, OPNsense, Cisco IOS). Dove non arriva ancora, la documentazione lo dice. Nemmeno ciò che configura dipende da StorageForge stesso: smettete di usarlo, e tutto continua a funzionare come normale configurazione degli strumenti sottostanti. L'unica eccezione è un job di backup la cui chiave scegliete di far rilasciare a ogni esecuzione.

## A chi si rivolge

- **Homelab cresciuti oltre la singola macchina:** un NAS, un hypervisor, qualche container, una o due VPS, e una configurazione che vive nella cronologia della shell e nella memoria di una sola persona.
- **Piccole imprese con una o due persone che si occupano dell'IT,** che devono sapere quali dati hanno una sola copia, chi può raggiungere che cosa e che cosa è cambiato, senza una suite enterprise né un abbonamento cloud.

## L'infrastruttura resta vostra

- **Self-hosted, senza alcun account da creare.** StorageForge gira come stack Docker Compose su una macchina di vostra proprietà, e non esiste un servizio cloud di StorageForge a cui iscriversi. Il suo indice degli host resta nel suo database, su quella macchina, e non contatta nulla al di fuori della vostra rete di sua iniziativa: il controllo delle release e ogni canale di avviso sono disattivati finché non li si configura.
- **Strumenti ordinari, risultati ordinari.** Una condivisione creata è una condivisione NFS o Samba, una pianificazione è un timer systemd, una regola firewall è una regola nftables, un backup è un repository restic, Borg o Kopia. Se si smette di usare StorageForge, non c'è nulla da cui migrare.
- **Open source con [Apache License 2.0](LICENSE).** Potete leggerlo, verificarlo, modificarlo ed eseguirlo. Tutto ciò che questo README descrive è nel codice open source.
- **Scambio di chiavi post-quantistico sui canali che controlla,** X25519 ibrido con ML-KEM-1024, e firme affiancate da ML-DSA-87. Dove un protocollo di terze parti non ha ancora un'opzione post-quantistica, l'inventario crittografico lo elenca come eccezione invece di nasconderlo. Vedere [Security](docs/security.md).
- **La protezione dei dati è più facile quando i dati non escono.** Tenere indice e log in sede aiuta a rispettare obblighi come il GDPR, ma nessuno strumento rende conformi da solo, e StorageForge non lo pretende.

## Che cosa è, e che cosa non è

StorageForge non porta con sé alcuno stack di storage. Accede via SSH e pilota gli strumenti già presenti sulle macchine: `rsync`, `zfs`, `btrfs`, LVM, mdadm, NFS, Samba, systemd, `nft` e così via. Una condivisione creata da StorageForge è una normale condivisione NFS o Samba, una pianificazione è un normale timer systemd e una copia è un normale `rsync` o invio di snapshot. Ciò che aggiunge è l'automazione: sa che cosa contiene ogni host, verifica un piano rispetto a queste informazioni prima che qualsiasi cosa venga eseguita e scrive lo script al posto vostro, così non occorre ricordare i comandi né il loro ordine.

Prende inoltre in carico ciò che esiste già, in modo che si possa modificare da un unico punto:

- **Layout dei dischi:** un host scansionato si apre nel planner come un progetto costruito a partire da ciò che c'è, compresi dischi, pool, sottovolumi, LVM, mdadm e mount.
- **Condivisioni NFS e Samba** trovate dalla scansione possono essere modificate. All'applicazione, la vecchia riga in `/etc/exports` o `smb.conf` viene commentata dopo un backup e da quel momento la condivisione è servita dal file di StorageForge.
- **Job rsnapshot e snapper** possono essere importati. Mantengono la propria configurazione e i propri timer, e StorageForge può eseguirli, sospenderli, ripristinare da essi e cambiarne la retention.
- **Container e VM** possono essere acquisiti come compose, unità Quadlet, XML libvirt o YAML Incus, e le letture successive vengono confrontate con l'acquisizione.
- **Impostazioni del Docker engine:** le chiavi modificate vengono unite al `daemon.json` già presente sull'host, e il vecchio file viene conservato.

Comporta quindi gli stessi rischi che eseguire quei comandi a mano, e richiede la stessa attenzione. Ogni script mostra che cosa farebbe prima di fare qualsiasi cosa: leggerlo prima di applicarlo. Conservare backup, e un modo per accedere a ogni macchina oltre a SSH, come si farebbe comunque. Eseguirlo nella LAN dietro il suo proxy TLS, non su internet.

È distribuito con licenza [Apache License, versione 2.0](LICENSE), senza alcuna garanzia, e nessuno dei suoi autori risponde di ciò che fa alle vostre macchine o ai vostri dati (sezioni 7 e 8 della licenza). Le release fino alla 0.6.11 inclusa sono state pubblicate con licenza WTFPL, versione 2, e restano disponibili con quella licenza. Buona parte del codice è stata scritta con l'aiuto dell'IA, e alcune funzionalità non sono ancora passate dal laboratorio (vedere [Come viene testato](#come-viene-testato)).

## Perché un control plane

Lo storage e le reti di qualche macchina tendono a vivere nella cronologia della shell, in una vecchia pagina wiki e nella memoria di una sola persona. Da lì è difficile rispondere alle domande che contano: quali dati hanno una sola copia, quali container usano questa cartella, questa copia ci starà, chi può raggiungere questa condivisione, e che cosa succede se questo disco manca quando parte il job?

Gli strumenti di monitoraggio mostrano quanto è pieno un disco. Gli strumenti di backup copiano ciò che si indica loro. Gli strumenti di configurazione applicano ciò che si descrive, ma non sanno che cosa c'è sul disco. StorageForge mette insieme questi pezzi: tiene un registro ricercabile di ciò che contiene ogni host e verifica ogni piano rispetto a quel registro prima che qualsiasi cosa venga eseguita.

StorageForge è sviluppato attivamente e in modo aperto. È giovane: leggere [A che punto è](#a-che-punto-è) prima di affidargli dati che non si possono perdere.

## Che cosa fa

- **Trova i file su ogni host.** Ricerca per nome, dimensione, età, host o cartella dalla web UI o dalla CLI, e visualizzazione di ciò che è cambiato tra una scansione e l'altra, delle cartelle duplicate e dei dati freddi.
- **Mappa lo storage.** Dischi, pool, dataset, mount, collegamenti, condivisioni e le copie tra di essi, come topologia modificabile e come grafo, con lo stato della protezione 3-2-1 su ciascuno. Legge i layout btrfs, ZFS, LVM, mdadm e LUKS.
- **Progetta gli host.** Il planner copre dispositivi, mount, collegamenti, capacità e protezione RAID, ed esporta file Bash, Ansible, systemd e blueprint.
- **Pianifica le modifiche.** Attività su cartelle, btrfs, ZFS e LVM, mount e unità, in ordine, come un playbook per lo storage.
- **Sposta e protegge i dati.** Copie, cutover, mirror, rsnapshot, mirror git e invii di snapshot. I job rsnapshot e snapper esistenti possono essere importati.
- **Distribuisce condivisioni**, per il server e per ogni client: NFS e SMB, e anche SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs e GlusterFS. Monta inoltre qualsiasi remote rclone su un host, con rclone crypt se richiesto. Vedere [Network filesystems](docs/network-filesystems.md).
- **Costruisce attività di storage a blocchi**, con controlli di sicurezza come "require mounted", poi le esegue a mano o con un timer.
- **Mostra l'inventario Docker, Podman e Git:** quali container usano una cartella, quali repository hanno lavoro non inviato (unpushed) o una sola copia.
- **Mostra ogni container e VM** nella [pagina Workloads](docs/workloads-page.md), come un unico albero di host, runtime e workload. Le azioni e la procedura guidata per un nuovo workload si concludono con piani di modifica verificati, e i guest Proxmox VE vengono creati con `qm` e `pct`. Le impostazioni dell'engine di un runtime Docker si modificano allo stesso modo.
- **Mappa la rete e l'infrastruttura:** reti, firewall, servizi in ascolto e chi può raggiungere che cosa, [dispositivi di rete](docs/network-devices.md) modificati con un unico linguaggio e con un rollback sul dispositivo stesso, e [connessioni alle piattaforme](docs/api-connections.md) per Proxmox VE, TrueNAS e altre.
- **Installa strumenti e ricostruisce host:** un catalogo [Toolbox](docs/toolbox.md) firmato di strumenti come WireGuard, e la [clonazione o migrazione di un host](docs/host-migration.md) tra macchine e VM.
- **Aiuta a individuare il ransomware e a limitarne i danni, e sorveglia la sicurezza:** esche, blocchi di retention, un freno lato host, log e un [agent](docs/agent.md) opzionale. Vedere [Ransomware defense](docs/ransomware-defense.md).
- **Genera avvisi** per job falliti, drift, stato di dischi e pool e un `/etc/fstab` danneggiato, e li invia ai canali di notifica configurati (ntfy, Gotify, webhook, SMS).
- **Scrive report:** report di architettura in Markdown ed esportazioni `.canvas` per Obsidian.

[What StorageForge can do](docs/capabilities.md) elenca tutto sotto forma di un unico albero.

## Come funziona

1. **Scansione.** Una chiave del vault associata si connette via SSH ed esegue normali comandi di lettura: `find`, `findmnt`, `lsblk`, `df`, `ip`, `ss`, `journalctl`, `zpool`, `git`, `docker` e le interrogazioni del gestore di pacchetti. Legge anche file come `/etc/fstab`, la configurazione di Samba e l'`authorized_keys` di ogni account. Una scansione non installa nulla, e l'unica cosa che lascia è una cartella temporanea di breve durata in `/tmp`, che poi rimuove.
2. **Consultazione.** Topologia, ricerca e pannelli di inventario rispondono a partire dall'indice, senza connettersi ad alcun host.
3. **Progettazione.** Indicare livelli, protezione, export e collegamenti. Le intenzioni espresse sopravvivono alle nuove scansioni.
4. **Pianificazione.** Preparare modifiche, spostamenti, condivisioni o un'attività. Ognuna viene verificata rispetto all'indice durante la modifica.
5. **Azione.** Scaricare lo script ed eseguirlo personalmente, oppure distribuirlo tramite il runner sull'host, che esegue solo script firmati da StorageForge. Eseguito senza opzioni, uno script si limita a riportare `ok`, `missing` o `conflict`. Modifica qualcosa solo se gli si passa il flag della modalità (`--apply`, oppure `--run`, `--install` o `--cutover` per spostamenti e attività).
6. **Nuova scansione.** La scansione successiva mostra il risultato e segnala un drift se qualcosa di distribuito è stato modificato a mano.

Le regole che ogni funzionalità segue sono in [Concetti](docs/it/concepts.md#le-regole).

## Che cosa lascia sugli host

Tutto ciò che StorageForge mette su un host funziona senza di esso. Gli script e le unità generati portano con sé i propri helper e non richiamano nulla sul controller di cui abbiano bisogno per funzionare.

- **Pianificazioni, attività di storage e job** (copie, mirror, rsnapshot, mirror git, invii di snapshot, i relativi controlli e rotazioni) partono da timer systemd sull'host, o da cron dove systemd non c'è. Il controller non li avvia mai. Un'esecuzione riferisce al controller se può; se non può, lo script lo dice, conserva il resoconto sull'host per la scansione successiva e prosegue.
- **Condivisioni, mount, regole firewall, reti private, tunnel e il sorvegliante delle esche anti-ransomware** sono normali servizi e configurazioni, e ripartono da soli dopo un riavvio.
- **Gli script installati si possono leggere ed eseguire a mano.** Senza flag si limitano a riportare, così si può vedere che cosa farebbe uno script senza che nient'altro sia in esecuzione.

Alcune cose richiedono invece il controller, o qualcosa da conservare per conto proprio:

- Nuovi deploy e modifiche, scansioni, avvisi e le viste web.
- **Le chiavi LUKS e rclone crypt risiedono nel vault del controller.** Conservarne una copia offline: senza, un host non può riaprire un pool cifrato dopo un riavvio se il controller non c'è più.
- I certificati host della CA SSH (90 giorni) e i certificati Nebula (due anni per impostazione predefinita) vengono rinnovati dal controller.
- In una rete privata in cui l'hub è il controller stesso, gli host smettono di raggiungersi attraverso di esso quando non c'è più.
- I blocchi di retention vengono rilasciati tramite il controller. Senza di esso, root sull'host deve rilasciarli a mano.

La rimozione dell'accesso di deploy (`storageforge-index deploy setup-script --remove`, eseguito come root) elimina l'account, il runner e la regola sudo di StorageForge e lascia al loro posto dati, condivisioni e timer. Un job o un invio di snapshot che accede a quell'host da un altro usa quell'account, quindi va spostato o rimosso prima. Ogni tipo di elemento che StorageForge installa (pianificazioni, attività, job, sorvegliante delle esche, agent, accesso di scansione) ha la propria disinstallazione.

## Che cosa può aprire su un host, e che cosa no

StorageForge non apre mai una porta né allenta un firewall di propria iniziativa. Ogni apertura deriva da qualcosa che una persona ha progettato e applicato, e il piano dice che cosa aprirà prima di essere eseguito. Le uniche modifiche al firewall che fa senza che qualcuno le applichi sono blocchi: il freno anti-ransomware, una volta armato.

- **La scansione** non apre porte, non cambia regole firewall e non aggiunge nulla. Vede solo ciò che l'account di scansione può leggere.
- **L'accesso di scansione in sola lettura** (opzionale, configurato una volta come root) non aggiunge regole sudoers. Aggiunge un gruppo, copie di `find` e `sha256sum` in grado di leggere ogni file senza scrivere nulla, una chiave con cui l'host firma i risultati delle scansioni e un job orario di root che raccoglie lo stato SMART e btrfs.
- **L'accesso di deploy** (opzionale) non apre porte e non tocca né il firewall né `sshd_config`. Aggiunge un account di sistema senza password, la cui chiave SSH può solo avviare il runner, e un file sudoers che permette a quell'account di eseguire due cose come root: il runner e l'insieme fisso di azioni che i job usano per servirsi a vicenda. Il runner verifica sull'host che ogni script sia stato firmato da questo controller, per questo host, negli ultimi dieci minuti, e che non sia mai stato eseguito prima. Una chiave di deploy rubata, da sola, non esegue nulla.
- **La password sudo** digitata per configurare l'accesso va a quella sola sessione SSH e non viene mai salvata, registrata nei log o nell'audit. Viene inviata solo a un host la cui chiave una persona ha confrontato e confermato. In alternativa si può eseguire personalmente lo script di configurazione come root.
- **Elementi che aprono porte quando li si applica:** condivisioni, strumenti della Toolbox, reti private e tunnel. Applicare una condivisione apre anche la sua porta nel firewall dell'host: con ufw solo verso i client elencati, ma con firewalld, o senza indirizzi elencati, verso qualsiasi origine. S3, WebDAV e rclone serve ascoltano su tutte le interfacce, così come gli strumenti della Toolbox il cui compito è servire la rete (WireGuard, OpenVPN, Samba, NFS, Caddy, Traefik e pochi altri). La maggior parte degli altri strumenti ascolta sull'interfaccia di loopback. Un tunnel può pubblicare un servizio senza aprire alcuna porta, quindi una lettura del firewall non lo mostrerà.
- **Le regole firewall e SSH** cambiano solo tramite un passo di un piano. Una regola di autorizzazione senza origine significa "da qualsiasi luogo". Su router e altri dispositivi di rete ogni modifica predispone prima un timer di rollback sul dispositivo stesso, che annulla la modifica se non viene confermata, anche se StorageForge non c'è più. Sugli host Linux quel timer è opzionale.
- **L'agent** è disattivato su ogni host finché qualcuno non lo attiva. Non resta mai in ascolto: chiama in uscita il controller e aggiunge una regola firewall che gli permette di raggiungere solo il controller. Attraverso quella connessione il controller può inviare solo plugin approvati, mai comandi.
- **Il controller** pubblica una sola porta, la 8443, solo HTTPS, su tutte le interfacce a meno di impostare `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Senza autenticarsi si possono raggiungere solo le pagine di accesso e di invito, un health check e gli endpoint dei report, ciascuno dei quali richiede un proprio token. I nodi remoti (porta 2222), il ricevitore dell'agent (7843) e netconsole sono componenti aggiuntivi separati, disattivati finché non li si avvia.

L'unica cosa da tenere a mente: una volta che un host ha l'accesso di deploy, chi controlla StorageForge e possiede il permesso `hosts.command` può eseguire lì i propri comandi come root. Non è più dell'accesso SSH root che gli è stato concesso, ma rende il controller qualcosa che vale la pena proteggere. Il resto della protezione:

- **Le chiavi SSH sono cifrate a riposo.** Una chiave derivata dal segreto del vault con Argon2id cifra una chiave AES-256-GCM distinta per ogni chiave SSH. Una chiave viene decifrata in memoria bloccata solo quando un'attività ne ha bisogno, consegnata a un ssh-agent che vive solo per quell'attività e cancellata subito dopo. Con l'[enclave delle chiavi](docs/secrets.md) opzionale, una piccola VM senza rete né disco, la chiave del vault e le chiavi SSH restano all'interno della VM e le firme vengono prodotte lì. Le chiavi RSA e le chiavi importate passano dal controller una sola volta, in ingresso.
- **I backup non contengono mai il segreto del vault.** Conservarlo altrove. Attivando il [secondo lucchetto](docs/security.md), il segreto da solo non apre nulla.
- **I segreti dei piani** (chiavi di autenticazione, password, token) restano nel vault finché un piano non viene applicato. Raggiungono l'host sullo standard input dell'esecuzione firmata e finiscono in memoria sotto `/run/storageforge/secrets`. Non compaiono mai in un piano, in uno script, in un'esportazione, nell'output di un'esecuzione o nel registro di audit.
- **Ogni azione verifica un permesso.** I ruoli sono insiemi di permessi, quattro dei quali predefiniti. L'esecuzione di comandi sugli host e altre azioni sensibili richiedono di nuovo la password dopo cinque minuti. Una chiave FIDO2 può servire per l'accesso e per confermare le azioni di emergenza. Le sessioni durano 30 minuti per impostazione predefinita, e i tentativi di accesso falliti sono soggetti a rate limiting. I ruoli si applicano alla web UI e all'API. La CLI sul server ha accesso completo.
- **Chiavi host:** StorageForge mantiene un proprio `known_hosts` e ignora `~/.ssh/config`. Salva la chiave di un host la prima volta che lo scansiona, e da quel momento una chiave cambiata fa fallire la connessione. Prima di inviare una password o di aprire la console, una persona deve confermare l'impronta.
- **Il registro di audit è append-only e concatenato tramite hash,** e `storageforge-index audit verify` lo verifica. Senza l'enclave, le voci tagliate dalla fine del registro non vengono rilevate. Con l'enclave sì.

[Security](docs/security.md) offre il quadro completo.

## Come viene testato

- **Suite di unit test:** circa 4.710 test in tre blocchi. *Light* è puro Python più l'API. *Medium* esegue gli script Bash generati contro strumenti simulati, lo scheduler, nft e iptables in modalità di verifica, e l'enclave e l'agent Rust reali. *Heavy* usa Chromium tramite Playwright, un vero sshd, Docker, il firewall del kernel e WireGuard. I test basati su proprietà girano in ogni esecuzione light, e di nuovo con 2.000 esempi e un nuovo seed in un'esecuzione *deep*.
- **Entrambi i database, a ogni release:** da 0.6.4 in poi ogni release esegue light, medium e heavy su SQLite e su PostgreSQL 16. Ogni esecuzione su PostgreSQL applica tutte le migrazioni a un database nuovo. L'aggiornamento di un database PostgreSQL 0.5.x esistente non è stato testato.
- **La CI** (GitHub e Forgejo) esegue ogni blocco su entrambi i database, ruff e shellcheck, zizmor sui workflow, un controllo che il planner del browser e `capacity.py` concordino, i test Rust dei crate dell'agent e del protocollo, e una build dell'immagine dell'enclave delle chiavi ripetuta due volte per verificarne la riproducibilità. Il job di scansione delle immagini (Trivy e Grype) è rosso per problemi noti nel kernel dell'enclave e nell'immagine di base, in attesa di una decisione.
- **Ogni funzionalità è collegata ai propri test:** `tests/feature_map.py` elenca ogni funzionalità con i suoi unit test e i controlli di laboratorio, e un test fallisce se una funzionalità, una route o un comando non ne ha.
- **Il [laboratorio KVM](docs/kvm-lab.md)** scansiona, distribuisce, invia dati tra host e rompe cose su VM usa e getta con Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux e Alpine, con btrfs, ZFS, LVM, mdadm, LUKS e XFS, più Proxmox VE, TrueNAS, XCP-ng, RouterOS, OpenWrt e OPNsense. Lavora soprattutto tramite l'API, e un controllo carica ogni pagina della web UI. L'ultima esecuzione completa, il 2026-11-17 per la 0.5.3, ha superato 589 controlli, nessuno fallito e 2 saltati.
- **Non ancora testato in laboratorio:** nessuna release 0.6.x è passata dal laboratorio. La maggior parte di ciò che ha aggiunto la 0.6.0 è solo costruito e coperto da unit test, compresi la pagina Workloads, le connessioni alle piattaforme, la Toolbox, l'agent, la CA SSH, i passi per le reti private e buona parte del lavoro su sicurezza, rete e migrazione. Il [changelog](CHANGELOG.md) indica quali. Alpine può essere scansionato, ma i deploy vengono rifiutati perché non ha bash né systemd.
- **Che cosa nessun test verifica ancora:** un test controlla che gli script contengano per intero il kit condiviso, e i test di job, invii e scheduler eseguono i veri programmi dell'host senza controller. Nessun test ancora interrompe il controller a metà esecuzione, né verifica che ogni script generato sia autosufficiente.

## Installazione

**Occorre** una macchina Linux con Docker e Compose v2 che possa raggiungere gli host via SSH, e host con un server SSH. Non serve installare nulla su un host per scansionarlo. [Installazione e configurazione](docs/it/install.md) è la guida completa: impostazioni, certificati, primo amministratore, accesso in sola lettura e di deploy, componenti opzionali, aggiornamento e rimozione.

**1. Avviarlo.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
docker compose up -d --build
```

`v0.6.11` è l'ultima release. Per ciò che è stato aggiunto da allora, fare invece il checkout di `main`, oppure di `mcp`, `proxy` o `mcp-proxy` per quelle funzionalità (vedere [A che punto è](#a-che-punto-è)).

**2. Conservare il segreto del vault altrove.** Senza di esso le chiavi SSH del vault non possono essere lette, e i backup non lo contengono mai.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Creare il primo amministratore, poi accedere.**

```bash
docker compose exec storageforge storageforge-index user add admin
```

Aprire `https://<this machine>:8443`. Il certificato è autofirmato: prima di accettarlo, confrontarne l'impronta con `docker compose logs init-secrets`.

**4. Scansionare un host.** Sull'host, creare un account `scan` senza password. Poi generare una chiave nel vault e inserirne la parte pubblica in `~scan/.ssh/authorized_keys` su quell'host, oppure usare **Keys → Install on a host**. Quindi:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

**5. Facoltativamente,** concedere all'host l'accesso di scansione in sola lettura (**Access**) in modo che le scansioni vedano ogni file. **Quando si vuole che modifichi qualcosa,** configurare l'accesso di deploy (**Deploy → Set up…**). Ciascuno chiede una password sudo una sola volta, solo per quella sessione.

Per provarlo senza toccare un host reale, `examples/demo/demo.sh` esegue l'intero flusso contro un target SSH usa e getta. Senza Docker, vedere [Installazione e configurazione → Senza Docker](docs/it/install.md#5-senza-docker).

## A che punto è

- **`main` è per lo più stabile** (il titolare del progetto, 2026-12-12). È la base: lo storage e le funzioni di base. Le correzioni arrivano lì per prime, ed è ciò che conviene eseguire se si segue un branch invece di una release. "Per lo più" significa che ciò che il [changelog](CHANGELOG.md) indica come *built, not lab-tested* non ha ancora incontrato una macchina reale in laboratorio (vedere [Come viene testato](#come-viene-testato)).
- La versione 0.6.11 (2026-11-27) è l'ultima release; `main` contiene altro da allora, elencato sotto *Unreleased* nel [changelog](CHANGELOG.md). Le release sono taggate `vX.Y.Z`.
- Sono mantenuti quattro branch, su GitHub e sul Forgejo del progetto:

  | Branch | Che cos'è | Stato |
  | :--- | :--- | :--- |
  | `main` | La base: lo storage e le funzioni di base | Per lo più stabile |
  | `mcp` | `main` più il [server MCP](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): assistenti IA e altri client MCP leggono l'indice, chiedono scansioni e ottengono script di piano che fanno solo un resoconto, senza modificare nulla su un host | Costruito e coperto da unit test, non testato in laboratorio |
  | `proxy` | `main` più SF Edge: pubblicare servizi delle reti locali tramite un exit node scelto tra i propri host, su una rete StorageForge dedicata, dietro un WAF fatto di pacchetti standard delle distribuzioni (nginx, ModSecurity con l'OWASP Core Rule Set, CrowdSec), con Authelia per gli accessi e una mappa di chi si connette e da dove | In fase di progettazione: [la specifica](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
  | `mcp-proxy` | Entrambi i precedenti | Segue `mcp` e `proxy` |

  `main` viene unito negli altri tre man mano che avanza, e `mcp-proxy` riceve `mcp` e `proxy` man mano che avanzano. Una funzionalità entra in `main` solo quando lo decide il titolare del progetto.
- È pensato per una LAN, dietro il suo proxy TLS. Non pubblicarlo su internet. L'unica porta che può essere esposta è quella opzionale del [tunnel per i nodi remoti](docs/remote-nodes.md).
- Dalla 0.6.2 in poi si segue la [roadmap 0.7.0](roadmap-0.7.0.md): il backend viene consolidato in modo che ogni compito sia svolto in un unico punto, con correzioni lungo il percorso. Ciò che non è ancora stato provato con un dispositivo o un servizio reale è elencato nel [changelog](CHANGELOG.md), in [roadmap.md](roadmap.md) e in [progress.md](progress.md).

## Orientarsi

| Dove | Che cosa |
| :--- | :--- |
| [docs/](docs/it/README.md) | Tutta la documentazione, a partire da [installazione e configurazione](docs/it/install.md), [primi passi](docs/it/getting-started.md), [concetti](docs/it/concepts.md) e [che cosa sa fare StorageForge](docs/capabilities.md) |
| [storageforge-indexer/](storageforge-indexer/README.md) | Il codice |
| [CHANGELOG.md](CHANGELOG.md) | Che cosa è cambiato |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribuire |
| `notebook/` | Risultati degli audit e roadmap, sotto forma di vault Obsidian |
