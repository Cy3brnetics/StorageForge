[English](../README.md) | [Deutsch](../de/README.md) | [Français](../fr/README.md) | [Español](../es/README.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](../README.md) al commit `8fee5da7`. In caso di discrepanze, fa fede la versione inglese. Sono tradotte solo le pagine [Installazione e configurazione](install.md), [Primi passi](getting-started.md) e [Concetti](concepts.md); gli altri link portano alle pagine in inglese.

# Documentazione di StorageForge

StorageForge mappa, pianifica e modifica lo storage di un parco di macchine Linux da un unico punto. Indicizza ogni host via SSH senza agent, mostra ciò che ha trovato come topologia modificabile e come grafo, verifica ogni piano rispetto a quell'indice e trasforma i piani in script che prima fanno un resoconto e solo dopo modificano qualcosa. Questi script si possono eseguire personalmente oppure distribuire tramite un runner firmato su ogni host.

![Vista topologia](../images/topology.jpg)

> **Nessuna promessa.** Probabilmente funzionerà, ma esegue comandi root su macchine e dispositivi, non è accompagnato da alcuna garanzia di alcun tipo, e nessuno dei suoi autori è responsabile se rompe qualcosa. Conservare backup testati e un accesso che non dipenda da esso, e provarlo prima su qualcosa di usa e getta. La versione completa si trova all'inizio del [README del progetto](../../README.it.md).

Il codice si trova in [`storageforge-indexer/`](../../storageforge-indexer). Il suo [README](../../storageforge-indexer/README.md) ne è la versione breve; queste pagine sono quella completa.

## Da dove iniziare

| Pagina | Contenuto |
| :--- | :--- |
| [Installazione e configurazione](install.md) | La guida completa: che cosa serve, impostazioni, certificati, il primo amministratore, un primo host con accesso in sola lettura e di deploy, libvirt, la console, Tailscale, avvisi, backup, nodi remoti, installazione senza Docker, aggiornamento e rimozione |
| [Primi passi](getting-started.md) | Installare con Docker o pip, creare un account, aggiungere una chiave, scansionare il primo host, eseguire la demo |
| [Concetti](concepts.md) | Come si combinano le parti, e le regole che ogni funzionalità segue |

## Tutte le funzionalità

La [guida alle funzionalità](../features/README.md) cataloga ogni funzionalità, con il suo funzionamento e schermate dal laboratorio KVM. [Che cosa sa fare StorageForge](../capabilities.md) copre lo stesso terreno sotto forma di un unico albero, ricavato dal codice, in cui ogni foglia è una cosa che sa fare; consultarlo per sapere se una funzione esiste.

## Utilizzo

| Pagina | Contenuto |
| :--- | :--- |
| [Web UI](../web-ui.md) | Le viste, i pannelli laterali, i menu contestuali e le altre pagine a cui rimanda l'intestazione, compresa [Workloads](../workloads-page.md) |
| [Planner](../planner.md) | Lo strumento di progettazione su `/planner`: dispositivi, mount, collegamenti, RAID, protezione, esportazione |
| [Scansione e ricerca](../scanning-and-search.md) | Che cosa legge una scansione, i limiti di sicurezza, la sincronizzazione incrementale, l'accesso in sola lettura, il rilevamento di git e Docker, i pattern di ricerca |
| [Piani e script](../plans-and-scripts.md) | Modifiche preparate, spostamenti di dati, condivisioni NFS/SMB e attività di storage costruite a blocchi, e gli script che producono |
| [Job di backup](../backup-jobs.md) | Snapshot di una cartella in un repository restic, Borg o Kopia (una cartella dell'host, un altro host StorageForge o un servizio di storage con credenziali dal vault), con retention come cancellazione, la chiave del repository conservata sull'host o rilasciata a ogni esecuzione, snapshot, navigazione e ripristino, backup configurati a mano rilevati, importati e presi in carico, e test di ripristino. Costruito, non testato in laboratorio |
| [La pagina Workloads](../workloads-page.md) | Ogni container e VM come un unico albero, come leggerlo, le azioni e la procedura guidata di creazione come piani, e i passi Proxmox VE. Costruito, non testato in laboratorio |
| [Template cloud-init](../cloud-init-templates.md) | Ciò che una nuova VM riceve al primo avvio oltre al proprio account di accesso (utenti, pacchetti, file, comandi, rete), definito una volta e richiamato per nome in un passo VM su libvirt, Proxmox VE, Incus, l'installazione del sistema operativo, Xen Orchestra o TrueNAS: i campi, le versioni e il vincolo di versione, che cosa supporta ogni sistema, i segreti dal vault e i controlli. Costruito, non testato in laboratorio |
| [Piani di modifica](../change-plans.md) | Come un piano passa da salvato ad applicato (controllo, resoconto, applicazione dal resoconto, 409 su un piano modificato), e il passo di installazione dei runtime |
| [Connessioni alle piattaforme](../api-connections.md) | Proxmox VE, Backup Server e Datacenter Manager letti tramite le loro API: il minimo di cui ha bisogno ogni token, la rilettura, il certificato vincolato e che cosa può fare con un token un'app web compromessa |
| [Segreti per i passi dei piani](../secrets.md) | L'archivio dei segreti: segreti creati, mostrati una volta, consegnati a un passo sullo stdin del runner, ruotati e rimossi, e che cosa l'app web può ricavarne |
| [Deployments](../deployments.md) | Accesso di deploy, il runner firmato, i job distribuiti, avvisi e drift |
| [Nodi remoti](../remote-nodes.md) | Host dietro NAT che si collegano tramite un tunnel blindato |
| [L'agent](../agent.md) | L'agent opzionale, attivato host per host: i suoi due programmi, gli account e l'unica riga sudoers, i runtime, i plugin e il manifest firmati, e che cosa può e non può fare. Costruito, non testato in laboratorio |
| [Filesystem di rete e storage remoto](../network-filesystems.md) | Montare un remote rclone (con rclone crypt sopra), i protocolli della procedura guidata delle condivisioni oltre a NFS e SMB (SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs, GlusterFS), e dove risiede ogni segreto. Costruito, non testato in laboratorio |
| [Proxmox, TrueNAS e XCP-ng](../appliances.md) | Collegarsi a queste piattaforme, e che cosa StorageForge può fare su ciascuna |

## Esercizio

| Pagina | Contenuto |
| :--- | :--- |
| [Sicurezza](../security.md) | Vault delle chiavi, l'enclave delle chiavi e il suo kernel con il relativo VEX, registro di audit, account e sessioni, identità degli host, hardening del container |
| [Difesa dal ransomware](../ransomware-defense.md) | Il pannello Security: esche, blocchi di retention, il freno lato host, quarantena, procedure, prove raccolte e che cosa è stato testato e che cosa no |
| [Operatività](../operations.md) | Configurazione, backup, certificati, retention, log, aggiornamenti, aggiornamenti delle dipendenze |
| [Disaster recovery](../disaster-recovery.md) | Che cosa conservare altrove, e la ricostruzione su una nuova macchina |
| [Console](../console.md) | Un terminale su un host o una VM nel browser: SSH via LAN o Tailscale, oppure la console seriale di una VM, con ogni sessione sottoposta ad audit e, facoltativamente, registrata per intero |
| [VM su libvirt](../vms.md) | Il pannello VM, snapshot solo disco con i filesystem congelati dal guest agent, ripristino ed eliminazione, snapshot e backup pianificati delle VM, modifica di una VM, reti e pool libvirt, e copia di una VM così com'è su un altro host libvirt |
| [Toolbox](../toolbox.md) | Strumenti da un catalogo firmato (WireGuard con il suo gestore dei peer, Cockpit, Uptime Kuma), installati sugli host come piani di modifica, con il metodo più sicuro per primo, etichette di rischio, override, rimozione che conserva i dati, adattatori che leggono lo stato di ogni strumento, voci personalizzate firmate sulla propria macchina, e che cosa la firma del catalogo protegge e che cosa no. Costruito, non testato in laboratorio |
| [Workloads](../workloads.md) | Stack compose, container LXC e istanze Incus con le loro etichette e regole firewall, aggiornamenti delle immagini con rollback, VM da ISO, consigli di posizionamento, MAC al deploy, Quadlet, adozione di un workload con drift, stack messi in quiescenza, workload gestiti esternamente, ed esportazioni Terraform, OpenTofu e Puppet. Costruito, non testato in laboratorio |
| [Clonazione e migrazione di host](../host-migration.md) | Copiare un server o un desktop tra macchine fisiche e VM in qualsiasi direzione, per test o migrazioni. In fase di progettazione; l'elenco dei pacchetti è costruito |
| [Host di destinazione](../target-hosts.md) | Di che cosa ha bisogno una macchina scansionata o modificata, e SSH per l'invio di snapshot |
| [Dispositivi di rete](../network-devices.md) | Router, switch e firewall, l'unico linguaggio di rete, modifiche con rollback sul dispositivo, lo scanner da attivare esplicitamente, il planner di gestione |
| [Firewall standardizzato (DSL in stile MikroTik)](../standardized-firewall-mikrotik.md) | Una specifica per un unico linguaggio firewall per ogni host, compilato per ciascun backend |
| [Stack di rete standardizzato (DSL in stile MikroTik)](../standardized-network-stack-mikrotik.md) | Una specifica per un unico linguaggio per l'intero stack di rete, compilato per ciascun backend |
| [Mappa dell'infrastruttura](../infrastructure-map.md) | Reti, firewall, servizi in ascolto, container e VM tra gli host, chi può raggiungere che cosa, e pianificare a partire da qui |
| [Laboratorio KVM](../kvm-lab.md) | Le VM di test usa e getta, i livelli di test e le distribuzioni coperte |
| [Risoluzione dei problemi](../troubleshooting.md) | Messaggi comuni, le loro cause e che cosa fare |
| [Riferimento CLI](../cli-reference.md) | Ogni comando `storageforge-index` |
| [Riferimento API](../api-reference.md) | Ogni route HTTP |
| [Database](../database.md) | Schema, migrazioni, come le query usano gli indici |

## Archivio

| Pagina | Contenuto |
| :--- | :--- |
| [Analisi del consolidamento del backend, 2026-11-26](../audit-2026-11-26-backend.md) | 107 punti in cui le funzionalità hanno una propria copia dello stesso compito, ciascuno verificato da un secondo lettore, e quelli lasciati separati di proposito |
| [Audit della UI, 2026-11-04](../audit-2026-11-04-ui.md) | Come sono organizzate e come si comportano le schermate, il planner a confronto con ciò che la piattaforma ha imparato da quando è stato scritto, e 41 rilievi con prove |
| [Caccia ai bug, 2026-11-25](../bug-hunt-2026-11-25.md) | I rilievi dell'audit dell'intero codice ancora aperti al rilascio della 0.6.0, ciascuno etichettato come confermato, plausibile o non verificato |
| [Segnalazioni di bug, 2026-11-10](../bug-reports-2026-11-10.md) | Sei segnalazioni di bug e difetti della UI, corretti nella 0.5.1 |
| [Validazione in laboratorio, 2026-11-01](../lab-validation-2026-11-01.md) | Orchestrazione dello storage nel laboratorio KVM, con l'attenzione rivolta ai casi limite e al ripristino |
| [Audit dei test, 2026-11-03](../test-audit-2026-11-03.md) | Che cosa coprivano le suite di test, il livello di laboratorio e la mappa delle funzionalità aggiunti, e i bug trovati |
| [Report dei test, 2026-11-16](../test-report-2026-11-16.md) | I blocchi di test, i test casuali, la copertura, le esecuzioni di stress su SQLite e PostgreSQL, i bug trovati e il crash |
| [Audit della difesa dal ransomware, 2026-11-02](../audit-2026-11-02-ransomware-defense.md) | La prima implementazione della roadmap, che cosa non andava e che cosa è emerso sostituendola |
| [Audit delle funzionalità, 2026-11-01](../audit-2026-11-01-features.md) | Il codice confrontato con la documentazione e messo alla prova in laboratorio, e ciò che non corrispondeva |
| [Audit del codice, 2026-11-01](../audit-2026-11-01-code.md) | Bug trovati leggendo il codice, e ciò che è stato verificato e trovato in ordine |
| [Audit di coerenza, 2026-10-29](../audit-2026-10-29.md) | Punti in cui il codice, il README e le regole in [Concetti](concepts.md) non concordano, trovati durante la stesura di queste pagine |
| [Progetto dei deploy](../../deployments-design.md) | Il progetto originale dei deploy (2026-10-27) |
| [Panorama competitivo](../competitive-landscape.md) | Strumenti simili nel settore, la genealogia del design (inventario del parco, piano prima della modifica, SSH senza agent) e matrice delle funzionalità |
| [Audit di sicurezza, 2026-10-28](../../security-audit-2026-10-28.md) | Rilievi e correzioni |
| [Parametri di sicurezza](../../security-parm.md) | Il modello delle minacce e la checklist di hardening, dal 2026-10-26 |
| [Roadmap](../../notebook/Roadmap.md) | L'ordine in cui sono stati affrontati i rilievi, fino al 2026-11-01. Il piano dei rilasci è la roadmap qui sotto |
| [Roadmap: 0.7.0](../../roadmap-0.7.0.md) | Che cosa viene dopo: le funzionalità che svolgono lo stesso compito condividono un unico backend, nelle versioni dalla 0.6.2 alla 0.7.0 |
| [Roadmap](../../roadmap.md) | Tutto ciò che è ancora aperto, sotto la 0.6.0. La roadmap del rilascio 0.4.0 e le altre roadmap concluse o superate sono nell'[archivio](../../archive/roadmaps/) |
| [Roadmap UI e UX](../../archive/roadmaps/ui-ux-roadmap.md) | Il dettaglio dietro le voci UI e UX della roadmap: come dovrebbero cambiare le schermate, in ordine, e come il planner cresce per stare al passo con la piattaforma |

Queste pagine sono pubblicate anche come wiki del progetto, su Forgejo e su GitHub. Si modificano qui, poi si compila e si invia ciascuna wiki: ogni build sostituisce quella wiki, e un link che non porta da nessuna parte la blocca. I link a file al di fuori di `docs/` assumono la forma di indirizzo dell'host indicato in `--repo-url`.

```bash
python3 docs/build-wiki.py --push                                    # the Forgejo wiki
python3 docs/build-wiki.py --push --remote git@github.com:Cy3brnetics/StorageForge.wiki.git \
    --repo-url https://github.com/Cy3brnetics/StorageForge          # the GitHub wiki
```

GitHub crea la wiki di un repository solo quando la sua prima pagina viene salvata nel browser, quindi prima del primo push aprire la scheda Wiki e salvare una volta una pagina qualsiasi.

Le schermate sono state acquisite da un'istanza locale con un host demo scansionato (`nas-demo`, il container di `examples/demo`) e il progetto di esempio `atlas`.
