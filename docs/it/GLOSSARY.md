[English](../README.md) | [Deutsch](../de/README.md) | [Français](../fr/README.md) | [Español](../es/README.md) | **Italiano**

> Questo glossario accompagna la traduzione italiana della documentazione di StorageForge (commit `8fee5da7`). Fa fede la versione inglese.

# Glossario della traduzione italiana

## Principi

- **Pubblico:** sistemisti e appassionati di homelab di lingua italiana. Il registro è tecnico e impersonale: le istruzioni usano l'infinito ("Aprire…", "Impostare…") o costruzioni con il "si", come nella manualistica tecnica italiana; non si usa né il "tu" né il "Lei". L'unica eccezione è la sezione "Perché esiste" del README, in prima persona come l'originale, dove l'autore si rivolge ai lettori al plurale ("Rubate pure l'idea").
- **Invariati:** blocchi di codice, comandi, opzioni, chiavi di configurazione, variabili d'ambiente, percorsi, URL, nomi di API e nomi di prodotto (StorageForge, ZFS, Btrfs, LVM, mdadm, LUKS, SMB, NFS, SSH, Proxmox VE, TrueNAS, Tailscale, ecc.). I commenti all'interno dei blocchi di codice restano in inglese, così i blocchi sono identici all'originale.
- **Etichette dell'interfaccia:** la web UI è in inglese; le etichette in grassetto (**Keys → Install on a host**, **Deploy → Set up…**, **Save design**, **I ran it: test**…) restano quindi come sono, per corrispondere a ciò che compare sullo schermo. Lo stesso vale per i nomi dei pannelli (**Topology**, **Scans**, **Access**, **Deploy**, **Audit**) e per i termini della tabella "Termini usati in queste pagine" (**Changes**, **Moves**, **Shares**, **Tasks**, **Jobs**, **Runner**).
- **Output degli script:** `ok`, `missing`, `conflict`, `warn`, `crit`, `ready` e gli stati di protezione (`protected`, `local-only`, `broken`, `unknown`) restano in inglese, perché sono le parole effettivamente mostrate. Anche "not known" e "Connection timed out" restano in inglese tra virgolette.
- **Titoli delle pagine non tradotte:** nei link verso pagine disponibili solo in inglese, il testo del link resta il titolo inglese (per esempio [Deployments], [Operations → Configuration]) quando compare nel corpo del testo; nelle tabelle dell'indice della documentazione è tradotto, per leggibilità.
- **Tipografia:** virgolette dritte "…" come nell'originale, separatore delle migliaia con il punto (4.710, 2.000), decimali non presenti. Le date restano in formato ISO (2026-11-27), come nell'originale. Gli anglicismi tecnici entrati nell'uso (deploy, mount, snapshot, pool, job, runner) sono maschili e invariabili al plurale.

## Scelte terminologiche

| Inglese | Italiano scelto | Nota |
| :--- | :--- | :--- |
| host | host | maschile, invariabile |
| fleet | parco (di macchine) | |
| controller | controller | |
| vault | vault | nome del componente; "vault delle chiavi" quando serve chiarezza |
| vault secret | segreto del vault | |
| binding / bind | associazione / associare | una chiave associata a un host, un glob o un CIDR; *binding* tra parentesi in Concetti |
| scan / rescan | scansione / nuova scansione, riscansionare | "scansionare" come verbo |
| index | indice | |
| design (noun) | progetto | il blueprint di un host; *design* tra parentesi in Concetti |
| blueprint | blueprint | nome del formato, invariato |
| planner | planner | lo strumento di progettazione `/planner`, invariato come nome proprio |
| plan / change plan / move plan | piano / piano di modifica / piano di spostamento | |
| stage (changes) | preparare | |
| apply | applicare | |
| deploy / deployment | deploy / distribuire | sostantivo "il deploy"; verbo "distribuire" |
| deploy access | accesso di deploy | |
| read-only scan access | accesso di scansione in sola lettura | |
| runner | runner | componente `storageforge-run`, invariato |
| job | job / job di backup | "job" per i job distribuiti (`storageforge-job`); *backup job* = "job di backup" |
| task (storage task) | attività (di storage) | |
| schedule | pianificazione | |
| timer (systemd) | timer | termine systemd |
| share | condivisione | |
| export (NFS/SMB) | export | sostantivo maschile, invariato |
| mount / mount point | mount / punto di mount | |
| pool, dataset, snapshot | pool, dataset, snapshot | vocabolario ZFS/Btrfs corrente in italiano |
| subvolume | sottovolume | |
| snapshot send | invio di snapshot | |
| copy, mirror, cutover | copia, mirror, cutover | "cutover" invariato, termine d'uso tra i sistemisti |
| retention / retention hold | retention / blocco di retention | |
| trash | cestino | |
| drift | drift | invariato, termine d'uso corrente |
| report (script, verb) | fare un resoconto / riportare | "report first" = "prima il resoconto" |
| report back (to the controller) | riferire, inviare i resoconti | |
| check | controllo / verifica | |
| guard / guardrail | controllo di sicurezza / limite di sicurezza | |
| topology / graph | topologia / grafo | |
| tier | livello | livelli di storage |
| 3-2-1 protection health | stato della protezione 3-2-1 | |
| health colours | colori di stato | |
| ransomware | ransomware | invariato, termine corrente in italiano |
| decoy | esca | |
| decoy watcher | sorvegliante delle esche | |
| brake (host-side) | freno (lato host) | |
| playbook (ransomware) | procedura | "playbook" conservato quando si tratta di Ansible o in senso figurato |
| key enclave | enclave delle chiavi | |
| second lock | secondo lucchetto | |
| audit log | registro di audit | |
| append-only, hash-chained | append-only, concatenato tramite hash | |
| host key / fingerprint | chiave host / impronta | |
| sign in / sign-in | accedere / accesso | |
| session | sessione | |
| role / permission | ruolo / permesso | |
| rate-limited | soggetto a rate limiting | |
| post-quantum key exchange | scambio di chiavi post-quantistico | |
| self-signed certificate | certificato autofirmato | |
| loopback | interfaccia di loopback | |
| LAN | LAN | |
| firewall / rule | firewall / regola | |
| rollback timer | timer di rollback | |
| network device | dispositivo di rete | |
| platform connection | connessione a una piattaforma | |
| remote node | nodo remoto | |
| tunnel | tunnel | |
| private network | rete privata | |
| listener | servizio in ascolto | |
| workload, runtime | workload, runtime | invariati (nome della pagina Workloads) |
| guest (VM) | guest | |
| stack (compose) | stack | maschile: "lo stack" |
| upgrade | aggiornamento / aggiornare | |
| remove / uninstall | rimuovere / disinstallare | |
| disaster recovery | disaster recovery | termine corrente in italiano |
| troubleshooting | risoluzione dei problemi | |
| roadmap | roadmap | |
| changelog | changelog | nome di file corrente |
| finding (audit) | rilievo | |
| lab / lab-tested | laboratorio / testato in laboratorio | |
| built, not lab-tested | costruito, non testato in laboratorio | |
| disposable | usa e getta | |
| homelab | homelab | |
