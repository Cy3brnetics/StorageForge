[English](README.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](README.md) nella versione del 12 dicembre 2026. In caso di discrepanze, fa fede la versione inglese.

# StorageForge

**Quattro branch, un solo codice.** Ogni branch è `main` più le funzionalità della sua riga:

| Branch | Che cosa cambia | Stato |
| :--- | :--- | :--- |
| [`main`](https://github.com/Cy3brnetics/StorageForge/tree/main) | La base: storage, rete, backup, workload e sicurezza. Tutto il resto si costruisce su di essa. | Per lo più stabile |
| [`mcp`](https://github.com/Cy3brnetics/StorageForge/tree/mcp) | Aggiunge un [server MCP](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): gli assistenti IA e gli altri client MCP possono leggere l'indice, chiedere scansioni e ottenere script di piano che si limitano a riferire. Non possono cambiare nulla su un host. | Costruito e coperto da test unitari |
| [`proxy`](https://github.com/Cy3brnetics/StorageForge/tree/proxy) | Aggiunge SF Edge (detto anche SFProxy): pubblicare servizi delle reti locali tramite un exit node scelto tra i propri host, con regole di accesso che negano per impostazione predefinita, accessi tramite Authelia, filtraggio delle richieste e una mappa di chi si collega e da dove. | Tutte le fasi realizzate e con test unitari, non ancora provate in laboratorio; [panoramica](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/edge.md), [la specifica](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
| [`mcp-proxy`](https://github.com/Cy3brnetics/StorageForge/tree/mcp-proxy) | Entrambi: il server MCP e SF Edge. | Segue `mcp` e `proxy` |

Nel dubbio? Usare `main`, o l'ultima release. L'[installer](#installazione) accetta `--branch mcp`, `proxy` o `mcp-proxy`.

**Il control plane self-hosted per homelab e piccole imprese.** Vedere, pianificare e modificare i propri server Linux da un unico punto: storage, rete, backup e workload, da un controller che gira sul proprio hardware.

StorageForge si collega alle macchine via SSH, tiene un indice di ciò che contiene ciascuna e trasforma ogni modifica in un piano che si legge prima che venga eseguito: condivisioni, pool, backup, regole firewall, reti WireGuard, container e VM. Per essere scansionato un host non ha bisogno di nulla di installato. Ciò che StorageForge configura appartiene all'host: continua a funzionare quando il controller è spento, e funziona ancora anche se il controller sparisse per sempre.

![Vista topologia](docs/images/topology.jpg)

## In breve

**Come funziona**

1. **Scansione.** Si collega agli host Linux via SSH e legge che cosa c'è con comandi comuni. Per scansionare un host non si installa nulla.
2. **Visione.** Tutto finisce in un unico indice in cui cercare: file, dischi, pool, condivisioni, backup, reti, container e VM, disegnati come una mappa.
3. **Piano.** Ogni modifica è un piano, verificato rispetto a quell'indice, che si legge prima che venga eseguito qualsiasi cosa.
4. **Applicazione.** Il piano diventa uno script che gira sull'host e si limita a riferire finché non gli si dice di agire. Ciò che configura è configurazione comune, che continua a funzionare senza StorageForge.

**Che cosa può sostituire**

In molti homelab e piccole realtà, StorageForge può prendere il posto di:

- la pagina wiki, il foglio di calcolo o lo schema disegnato a mano che dice quale disco, quale condivisione e quale backup si trovano dove;
- gli script di backup con `rsync` e cron scritti a mano, e i controlli che nessuno ha scritto per loro;
- l'accesso a ogni server per trovare un file, una cartella duplicata o che cosa ha riempito un disco;
- la modifica a mano di `/etc/exports`, `smb.conf` e `/etc/fstab`, o un pannello web separato su ogni server per il suo storage e le sue condivisioni;
- script firewall per singolo host e file di configurazione WireGuard tenuti allineati a mano;
- un mosaico di script che avvisano di dischi pieni, unità che si guastano e job falliti;
- una dashboard diversa per Docker, Podman, libvirt, Incus e Proxmox VE solo per vedere che cosa gira dove.

Non sostituisce gli strumenti sottostanti. Li pilota: NFS, Samba, systemd, nftables, WireGuard, restic, Borg, ZFS, btrfs e gli altri restano quelli che fanno il lavoro.

## In che cosa crede

**Libertà e controllo sulle proprie macchine e sui propri dati.** È lo scopo di ogni progetto dello stesso autore, e ne discende l'obiettivo principale di StorageForge: essere il più universale possibile, senza legarsi a nessun sistema in particolare. Funziona con ciò che già usate: distribuzioni Linux (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), filesystem e gestori di volumi (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hypervisor e appliance di storage (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker e Podman, e apparati di rete (RouterOS, OpenWrt, OPNsense, Cisco IOS). Dove non arriva ancora, la documentazione lo dice. Nemmeno ciò che configura dipende da StorageForge stesso: smettete di usarlo, e tutto continua a funzionare come normale configurazione degli strumenti sottostanti. L'unica eccezione è un job di backup la cui chiave scegliete di far rilasciare a ogni esecuzione.

**Fatene un fork e rendetelo vostro.** StorageForge vuole essere un buon mattone da costruzione, non un prodotto finito da prendere o lasciare così com'è. Fatene un fork, sfoltitelo, modificatelo o costruiteci sopra per adattarlo a ciò che vi serve: la licenza Apache lo consente, senza dover chiedere a nessuno. Le modifiche che vale la pena condividere sono benvenute (vedere [Contribuire](CONTRIBUTING.md)), ma non c'è alcun obbligo.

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

## Funzionalità

**949 funzionalità sono già realizzate**, e altre 35 sono previste. [What StorageForge can do](docs/capabilities.md) le elenca tutte sotto forma di un unico albero. In sintesi:

- **File:** un indice di ogni host via SSH, in cui cercare per nome, dimensione, età, host o cartella dalla web UI o dalla CLI; che cosa è cambiato tra una scansione e l'altra, cartelle duplicate, dati freddi, andamento della capacità e log degli host; inventario Git, Docker e Podman; passi sulle cartelle (creare, spostare, cestinare, permessi, cancellazione sicura, archivi).
- **Storage:** dischi e partizioni, formattazione, stato SMART e cancellazione sicura; mount e `/etc/fstab`; btrfs, ZFS, LVM, mdadm e LUKS, dalla creazione di un pool alla sostituzione di un disco; un calcolatore RAID; un planner che progetta un intero host ed esporta file Bash, Ansible, systemd e blueprint.
- **Condivisioni e storage remoto:** NFS, SMB, SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs e GlusterFS, server e client in un unico deploy e limitati ai propri client; qualsiasi remote rclone montato su un host, con rclone crypt.
- **Backup e copie:** job di copia, mirror, rotazione, rsnapshot, archivio Git e verifica; invii di snapshot btrfs e ZFS tra host; restic, Borg, Kopia e Proxmox Backup Server; backup pianificati delle VM e test di ripristino; importazione dei job rsnapshot e snapper esistenti; una griglia di protezione 3-2-1 e avvisi sull'ultima copia; backup notturni di StorageForge stesso.
- **Snapshot:** snapshot btrfs, ZFS, LVM e delle VM, stack di container messi in quiescenza, blocchi, criteri di retention e un'anteprima prima del rollback.
- **Workload:** ogni container e VM in un'unica pagina, su Docker, Podman, LXC, Incus, libvirt e Proxmox VE; creare, modificare, avviare, fermare, fare snapshot, adottare e rimuovere, sempre come piano verificato; VM da immagini cloud, ISO o dischi fisici; runtime installati automaticamente; esportazioni verso Terraform, OpenTofu, Puppet e Ansible.
- **Host e ricostruzioni:** configurazioni degli host salvate, con differenze e script di reinstallazione; clonazione e migrazione tra macchine fisiche e VM; un secondo sistema accanto al primo; aggiornamenti di sistema su host apt, dnf, zypper e pacman; disaster recovery del controller stesso.
- **Rete:** bridge, VLAN, bond, rotte e indirizzi; regole firewall per nftables, iptables, firewalld e ufw con timer di rollback; reti private (la rete WireGuard propria di StorageForge, WireGuard, Tailscale, Headscale, NetBird, ZeroTier, Nebula, OpenZiti, Netmaker, OpenVPN, strongSwan); tunnel (Cloudflare Tunnel, Pangolin, frp, ngrok); dispositivi di rete (RouterOS, OpenWrt, OPNsense, Cisco IOS) tramite un unico linguaggio con rollback sul dispositivo; una mappa dell'infrastruttura che dice chi raggiunge una porta, che cosa è esposto e che cosa è cambiato.
- **Sicurezza:** un centro sicurezza con una baseline di hardening, controlli di integrità e di rilevamento e pacchetti di evidenze; passi di hardening per kernel, SSH, SELinux e AppArmor; un'autorità di certificazione SSH; ruoli, chiavi FIDO2 e riautenticazione; un audit log concatenato tramite hash; un'enclave delle chiavi opzionale in una VM; scansione delle immagini con Trivy, Grype e OpenSCAP; una console web sottoposta ad audit.
- **Difesa dal ransomware:** file esca, un freno lato host, blocchi di retention, passi di quarantena e airgap, viste del raggio d'impatto e della clean room, playbook e una timeline. Vedere [Ransomware defense](docs/ransomware-defense.md).
- **Segreti e chiavi:** un vault cifrato di chiavi SSH (Argon2id, AES-256-GCM), un archivio di segreti che li consegna agli host sullo standard input, chiavi host fissate e token API di cui si controlla la scadenza.
- **Monitoraggio e avvisi:** un centro notifiche alimentato da job, drift, scansioni, mount, dischi, pool, backup, certificati e dispositivi; canali per ntfy, Gotify, webhook, PagerDuty e SMS; regole e anomalie nei log; SMART, CPU, memoria, I/O, scrub e ricostruzioni RAID.
- **Piani di modifica e deploy:** passi preparati e verificati che diventano Bash o Ansible; un runner firmato su ogni host; uno scheduler con finestre, jitter e limiti di concorrenza; rilevamento del drift su tutto ciò che è distribuito; nodi remoti dietro NAT tramite un tunnel.
- **Edge (nel branch `proxy`):** pubblicare servizi locali tramite un'uscita scelta tra i propri host, o un guest dietro l'unico indirizzo pubblico di un host Proxmox VE: nginx con ModSecurity e l'OWASP CRS, regole di accesso che negano per impostazione predefinita, accessi tramite Authelia, certificati via ACME (HTTP-01 o DNS-01), i propri domini e record DNS con le uscite come nameserver, CrowdSec, telefoni e portatili su un tunnel WireGuard sempre attivo, una mappa dei visitatori e avvisi; configurato con una procedura guidata in sei passi come un unico piano, oppure autonomo e adottato in seguito. Non ancora provato in laboratorio. Vedere [SF Edge](docs/edge.md).
- **Toolbox:** un catalogo firmato di strumenti da installare e rimuovere sugli host, come WireGuard, Caddy, Prometheus, Grafana, Uptime Kuma e Wazuh, ciascuno con la sua esposizione e il suo rischio mostrati per primi. Vedere [Toolbox](docs/toolbox.md).
- **Integrazioni:** Proxmox VE, Proxmox Backup Server, TrueNAS, Xen Orchestra, Portainer, Dockhand, Komodo e Pangolin tramite le loro API; esportazioni verso NetBox, Grafana, canvas di Obsidian e report Markdown.
- **Agent (opzionale):** un piccolo agent in Rust che si collega da sé al controller per osservare le modifiche ai file ed eseguire plugin firmati, e che non resta mai in ascolto. Vedere [Agent](docs/agent.md).
- **Interfacce:** una web UI con palette dei comandi, scorciatoie da tastiera e deep link, e contrasto WCAG AA nei temi chiaro e scuro (vedere [Accessibilità](ACCESSIBILITY.md)); una CLI completa; un'API con gli stessi permessi dell'interfaccia.

## Come funziona, passo per passo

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
- **Il controller** pubblica una sola porta, la 8443, solo HTTPS, su tutte le interfacce a meno di impostare `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Senza autenticarsi si può raggiungere solo il portale di accesso, un health check e gli endpoint dei report, ciascuno dei quali richiede un proprio token. I nodi remoti (porta 2222), il ricevitore dell'agent (7843) e netconsole sono componenti aggiuntivi separati, disattivati finché non li si avvia.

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

**In una riga.** Sulla macchina che eseguirà StorageForge:

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

Clona il repository, passa all'ultima release, costruisce e avvia lo stack, attende che sia in salute e mostra i passi successivi. Non installa mai Docker al posto vostro. In un terminale chiede prima la posizione, il branch, il database, la rete, un nome visualizzato e un logo, il nome con cui si accede e il primo amministratore, gli aggiornamenti automatici e quali funzioni attivare, poi mostra il comando che installa allo stesso modo senza domande. Aggiungere `-s -- --branch mcp` (oppure `proxy`, `mcp-proxy`, `main`) dopo `sh` per eseguire un branch, `--postgres` per PostgreSQL, `--localhost` per tenere la web UI su questa macchina, `--auth-domain NOME` per il nome con cui i browser la aprono (come `sf.home.lan`; il predefinito è il nome completo di questa macchina), `--auto-update` per installare da quel momento ogni nuova release firmata di quel branch, e `--help` per il resto. Rieseguirlo per aggiornare. Per leggerlo prima: `curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh -o install.sh && less install.sh && sh install.sh`.

**Oppure a mano, passo per passo:**

**1. Avviarlo.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env   # il nome con cui i browser la aprono (main e successivi)
docker compose up -d --build
```

`v0.6.11` è l'ultima release. Per ciò che è stato aggiunto da allora, fare invece il checkout di `main`, oppure di `mcp`, `proxy` o `mcp-proxy` per quelle funzionalità (vedere [A che punto è](#a-che-punto-è)).

**2. Conservare il segreto del vault altrove.** Senza di esso le chiavi SSH del vault non possono essere lette, e i backup non lo contengono mai.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Creare il primo amministratore da un link di invito, poi accedere.**

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

Stampa un link monouso, `https://storageforge.lan:8443/invite/…` (il nome in `STORAGEFORGE_AUTH_DOMAIN`), e il suo codice QR per un telefono. Il programma di installazione crea questo link da sé quando si nomina l'amministratore senza dargli una password, e altrimenti stampa questo comando nei suoi ultimi passi; se il link va perso o scade, `setup invite admin --renew --qr` ne dà uno nuovo. Aprire il link: la pagina fa installare l'autorità web propria di questo server, che firma il suo certificato (confrontarne prima l'impronta con `docker compose exec storageforge storageforge-index tls state`), scegliere una password, poi accedere al portale e aggiungere un secondo fattore. Il codice monouso che il portale chiede per confermare la propria identità compare nella pagina di invito. Poi si apre la pagina **Setup**: invitare altre persone in blocco e collegare i server in blocco. (`authelia user add` crea invece un account con password; il suo codice è in `/account/code`.)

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
- La versione 0.6.11 (2026-11-27) è l'ultima release; `main` contiene altro da allora, elencato sotto *Unreleased* nel [changelog](CHANGELOG.md). Ogni branch ha i propri tag di release firmati: `vX.Y.Z` su `main`, e `vX.Y.Z-mcp`, `vX.Y.Z-proxy` e `vX.Y.Z-mcp-proxy` sugli altri, tutti della stessa versione, così un'installazione di qualsiasi branch può aggiornarsi da sola ([Updates](docs/operations.md#updates)).
- Sono mantenuti quattro branch, su GitHub e sul Forgejo del progetto:

  I quattro branch sono descritti [all'inizio di questa pagina](#storageforge).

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
