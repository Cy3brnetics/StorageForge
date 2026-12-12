[English](../concepts.md) | [Deutsch](../de/concepts.md) | [Français](../fr/concepts.md) | [Español](../es/concepts.md) | **Italiano**

> **Traduzione.** Questo documento è una traduzione dell'[originale inglese](../concepts.md) al commit `8fee5da7`. In caso di discrepanze, fa fede la versione inglese.

# Concetti

## I componenti

```text
           hosts (no agent)                               StorageForge
 ┌──────────────────────────────┐   ssh, key from vault   ┌─────────────────────────────────────────────┐
 │ find, findmnt, lsblk, df,    │ ◄────────────────────── │ scanner ─► index (SQLite or PostgreSQL)     │
 │ zpool, git, docker (read)    │                         │              │                              │
 │                              │                         │   design ◄───┴──► graph, topology, reports  │
 │ storageforge-run   (deploys) │ ◄── signed scripts ──── │   plans: changes · moves · shares · tasks   │
 │ storageforge-job   (jobs)    │ ── run reports ───────► │     └► check against the index              │
 └──────────────────────────────┘                         │     └► script (download) or deploy (signed) │
                                                          └─────────────────────────────────────────────┘
```

| Componente | Che cos'è | Dove risiede |
| :--- | :--- | :--- |
| **Vault** | Chiavi private SSH, cifrate con una chiave derivata da `STORAGEFORGE_VAULT_SECRET` | `ssh_keys`, `key_bindings`, `vault_meta` |
| **Associazione** (*binding*) | Quale chiave e quale utente raggiungono quale host, glob o CIDR, e a quale scopo (`scan`, `checksum`, `deploy`) | `key_bindings` |
| **Scansione** | Un passaggio in sola lettura su un host: l'inventario, poi ogni file su ogni mount idoneo | `scans`, `hosts`, `mounts` |
| **Indice** | Ogni file e cartella trovati dalle scansioni, tenuti aggiornati confrontando ogni scansione con la precedente | `directories`, `file_records`, `file_changes` |
| **Progetto** (*design*) | Il blueprint `storageforge/v1` di un host: ciò che la scansione ha trovato più ciò che solo l'utente sa (livelli, protezione, export, collegamenti) | `blueprints` |
| **Grafo** | Host, pool, filesystem, punti di mount e link simbolici con lo stato 3-2-1, ricostruiti dall'indice e dal progetto | `graph_nodes`, `graph_edges` |
| **Piano** | Un elenco ordinato di passi su uno o più host: un piano di modifica, un piano di spostamento, le condivisioni di un host o un'attività | `change_plans`, `move_plans`, `blueprints`, `storage_tasks` |
| **Deploy** | Un piano eseguito sui propri host tramite `storageforge-run`, che esegue solo script firmati da StorageForge | `deploy_runs`, `deployed`, `jobs` |
| **Registro di audit** | Ogni connessione, scansione, accesso, salvataggio di un piano e deploy, concatenati con un HMAC | `audit_log` |

## Il flusso

1. **Scansione.** StorageForge si connette con una chiave del vault associata e legge l'host. Lì non viene scritto nulla.
2. **Consultazione.** I pannelli di topologia, grafo, ricerca e inventario rispondono a partire dall'indice. Non si connettono mai a un host.
3. **Progettazione.** Indicare livelli, protezione, export e collegamenti pianificati sulla topologia o nel planner, poi **Save design**. Il progetto sopravvive alle nuove scansioni: l'hardware viene riletto dalla scansione, le intenzioni restano.
4. **Pianificazione.** Preparare modifiche, spostamenti, condivisioni o un'attività. Ognuna viene verificata rispetto all'indice durante la modifica.
5. **Azione.** Scaricare lo script ed eseguirlo personalmente, oppure distribuirlo con **Deploy**. In entrambi i casi prima fa un resoconto e modifica qualcosa solo se richiesto.
6. **Nuova scansione.** La scansione successiva mostra il risultato e segnala un *drift* se qualcosa di distribuito è stato modificato a mano.

## Le regole

Ogni funzionalità segue le stesse regole. Chi ne aggiunge una deve seguirle a sua volta; l'[audit](../audit-2026-10-29.md) elenca i punti che non lo fanno ancora.

**Lettura**

1. **Le scansioni si limitano a leggere.** Una scansione esegue `find`, `findmnt`, `lsblk`, `df` e simili sotto `nice`/`ionice`. Modificare un host è sempre un passo separato ed esplicito.
2. **Le viste rispondono dall'indice.** La navigazione, i controlli, la ricerca, i pannelli Docker e Git e il planner non aprono mai una connessione SSH. Ciò che è stato creato dopo l'ultima scansione compare dopo la successiva.
3. **Un passaggio fallito non cancella nulla.** Un flusso troncato, un errore SSH o la scomparsa improvvisa di oltre metà di un mount lasciano l'indice com'era.

**Pianificazione**

4. **Prima i controlli, poi gli script.** Ogni tipo di piano ha un controllo che lo percorre in ordine rispetto all'indice (i passi successivi vedono ciò che creano i precedenti) e restituisce `ok`, `warn` o `crit` per ogni passo.
5. **Le intenzioni dell'utente gli appartengono.** Tutto ciò che la scansione non può sapere (livelli, protezione, export, collegamenti, layout) viene conservato attraverso le nuove scansioni e **Refresh from latest scan**.
6. **Gli identificatori sono parole sicure.** Il testo in progetti e piani non può contenere caratteri di controllo né `< > " \``, e i nomi (dispositivi, pool, dataset, sottovolumi) contengono solo ciò che i rispettivi strumenti accettano, così nulla di ciò che viene digitato può evadere da una riga di uno script generato o da una pagina.

**Modifica**

7. **Prima il resoconto.** Uno script generato eseguito senza opzioni si limita a riportare, con le stesse parole ovunque: `ok` (già a posto), `missing` (verrebbe modificato) e `conflict` (bloccato). Per modificare qualcosa serve un flag di modalità:

   | Script | Flag che apporta modifiche | Blocco aggiuntivo |
   | :--- | :--- | :--- |
   | `changes-<plan>.sh` | `--apply` | `--destructive` per partizionamento, formattazione e aggiunta di dispositivi |
   | `shares-<host>.sh` | `--apply` | |
   | `<move plan>.sh` | `--run`, `--verify`, `--cutover`, `--install` | `--cutover` solo dopo una verifica senza errori |
   | `task-<name>.sh` | `--run`, `--install`, `--uninstall` | |

   `--apply` rende un host conforme a una descrizione (convergenza); `--run` esegue un'azione (ripetibile).
8. **Idempotenza.** Ogni passo controlla prima di agire, quindi una riesecuzione dopo un errore riprende da dove si era interrotta.
9. **Nulla viene cancellato a meno di scegliere un passo che cancella.** I passi che lo fanno lo dichiarano, e sono marcati come distruttivi dove possono far perdere dati: cancellazione sicura e azzeramento sicuro, un mirror con cancellazione, l'eliminazione di snapshot in un'attività, la riduzione di una retention e la retention di un passo di backup, che dimentica gli snapshot. Tutto il resto conserva ciò che sostituisce. Ciò che viene scartato finisce nell'unico cestino dell'host, `.storageforge-trash/<date>/<the whole path>` sull'unità locale con più spazio libero al momento dell'esecuzione dello script (`SF_TRASH_HOME=/somewhere` permette invece di sceglierlo); un'origine spostata diventa `<name>.migrated-<date>`; una cartella trasformata in sottovolume lascia l'originale nel cestino; fstab e `smb.conf` vengono salvati prima di ogni modifica e ripristinati se la verifica fallisce.
10. **Distruttivo significa tre blocchi.** Le attività sulle unità richiedono che il dispositivo sia digitato due volte nel piano, `--destructive` sulla riga di comando, e che il dispositivo non sia montato, usato come swap né parte di RAID, LVM o LUKS.
11. **Ogni script gira ovunque.** `--host [user@]host` copia lo script su quella macchina e lo esegue lì con sudo. L'agent SSH dell'utente viene inoltrato solo con `--forward-agent`.

**Fiducia**

12. **I segreti non toccano mai il disco in chiaro.** Le chiavi vengono decifrate in memoria bloccata e consegnate a un `ssh-agent` di breve durata su tmpfs. Le password per i passi di configurazione una tantum (installazione delle chiavi, accesso di scansione, accesso di deploy) vanno a una sola sessione SSH tramite un helper askpass e non vengono mai salvate né registrate nei log. *L'eccezione del proprietario, per le chiavi dei repository:* un test di ripristino o un [job di backup](../backup-jobs.md#the-repository-key) conserva la chiave del proprio repository restic, Borg o Kopia, e un job di backup le proprie credenziali di storage, in un file leggibile solo da root sul suo host, così i backup pianificati continuano a girare anche senza StorageForge (regola 16). Un job di backup può invece farsi rilasciare la chiave a ogni esecuzione, senza mai conservarla sull'host.
13. **I comandi sugli host richiedono una password recente.** Tutto ciò che viene eseguito su un host dalla web UI chiede di nuovo la password, a meno che non sia stata digitata negli ultimi 5 minuti.
14. **Tutto viene sottoposto ad audit.** Il registro di audit è append-only e concatenato tramite hash; `audit verify` individua una riga modificata, eliminata o riordinata.
15. **Un nome non prova nulla.** Gli host sono vincolati alle loro chiavi host SSH e al loro machine id. Una macchina che rivendica un nome già indicizzato viene rifiutata, e un deploy firmato gira solo sulla macchina per cui è stato firmato.

**Indipendenza**

16. **Ciò che StorageForge crea gli sopravvive.** StorageForge è un client SSH con qualcosa in più, e i suoi host non dipendono da esso. Una condivisione, un pool, una pianificazione, un job, un tunnel o una regola firewall configurati da StorageForge continuano a funzionare quando il controller è spento, e funzionano ancora anche se il controller e il suo database sparissero per sempre. Per questo tutto ciò che viene messo su un host è completo di per sé: uno script o un'unità generati portano con sé i propri helper e non richiamano nulla sul controller di cui abbiano bisogno per funzionare. Riferire al controller è un di più, e un host che non riesce a raggiungerlo prosegue. (Il proprietario, 2026-11-26.) L'unica eccezione è un job di backup la cui chiave di repository viene rilasciata a ogni esecuzione: è StorageForge ad avviarne ogni esecuzione, quindi i suoi backup si fermano mentre StorageForge è spento, per scelta del proprietario e come il passo stesso dichiara ([Backup jobs](../backup-jobs.md#released-at-each-run)).

## Colori di stato

Il grafo e la topologia colorano ogni nodo secondo la regola 3-2-1:

| Colore | Stato | Significato |
| :--- | :--- | :--- |
| 🟢 | protected | Snapshot e una copia fuori sede convalidata |
| 🟡 | local-only | Un solo sito, oppure una copia non aggiornata |
| 🔴 | broken | Collegamento interrotto, destinazione offline, pool guasto |
| grigio | unknown | Ancora nessun dato sulla protezione |

Pool e host assumono lo stato peggiore di ciò che contengono. Una scansione non può vedere le politiche di sincronizzazione, snapshot o backup, quindi un host appena scansionato resta grigio finché il suo progetto non dice altrimenti.

## Termini usati in queste pagine

| Termine | Significato |
| :--- | :--- |
| **Changes** | Piani di modifica preparati (cartelle, btrfs, mount, unità). La CLI li chiama `plan`, perché `changes` elenca già le modifiche ai file tra una scansione e l'altra. L'API è `/api/changes`. |
| **Moves** | Piani di spostamento: passi rsync, rsnapshot e git-mirror tra cartelle, e passi di backup verso un repository restic, Borg o Kopia |
| **Shares** | Export NFS e SMB nel progetto di un host |
| **Tasks** | Piccoli programmi costruiti a blocchi che girano su un host, a mano o con un timer |
| **Jobs** | I passi di un piano di spostamento una volta distribuiti, eseguiti da `storageforge-job` tramite timer systemd |
| **Runner** | `storageforge-run`, che verifica ed esegue come root gli script firmati su un host |
