[English](../concepts.md) | [Deutsch](../de/concepts.md) | **Français** | [Español](../es/concepts.md) | [Italiano](../it/concepts.md)

> **Traduction.** Ce document est une traduction de l'[original anglais](../concepts.md) au commit `8fee5da7`. En cas de divergence, c'est la version anglaise qui fait foi.

# Concepts

## Les éléments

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

| Élément | Ce que c'est | Où il est stocké |
| :--- | :--- | :--- |
| **Coffre** (*vault*) | Les clés privées SSH, chiffrées avec une clé dérivée de `STORAGEFORGE_VAULT_SECRET` | `ssh_keys`, `key_bindings`, `vault_meta` |
| **Association** (*binding*) | Quelle clé et quel utilisateur joignent quel hôte, motif glob ou CIDR, et dans quel but (`scan`, `checksum`, `deploy`) | `key_bindings` |
| **Scan** | Un parcours en lecture seule d'un hôte : l'inventaire, puis chaque fichier de chaque point de montage éligible | `scans`, `hosts`, `mounts` |
| **Index** | Chaque fichier et dossier trouvé par les scans, tenu à jour en comparant chaque scan au précédent | `directories`, `file_records`, `file_changes` |
| **Conception** (*design*) | Le blueprint `storageforge/v1` d'un hôte : ce que le scan a trouvé, plus ce que vous seul savez (niveaux, protection, exports, liens) | `blueprints` |
| **Graphe** | Hôtes, pools, systèmes de fichiers, points de montage et liens symboliques avec leur état 3-2-1, reconstruits à partir de l'index et de la conception | `graph_nodes`, `graph_edges` |
| **Plan** | Une liste ordonnée d'étapes sur un ou plusieurs hôtes : un plan de changement, un plan de déplacement, les partages d'un hôte ou une tâche | `change_plans`, `move_plans`, `blueprints`, `storage_tasks` |
| **Déploiement** | Un plan exécuté sur ses hôtes via `storageforge-run`, qui n'exécute que des scripts signés par StorageForge | `deploy_runs`, `deployed`, `jobs` |
| **Journal d'audit** | Chaque connexion, scan, ouverture de session, enregistrement de plan et déploiement, chaînés par un HMAC | `audit_log` |

## Le déroulement

1. **Scanner.** StorageForge se connecte avec une clé du coffre associée à l'hôte et lit celui-ci. Rien n'y est écrit.
2. **Consulter.** La topologie, le graphe, la recherche et les panneaux d'inventaire répondent à partir de l'index. Ils ne se connectent jamais à un hôte.
3. **Concevoir.** Indiquez les niveaux, la protection, les exports et les liens prévus dans la topologie ou dans le planificateur, puis cliquez sur **Save design**. La conception survit aux nouveaux scans : le matériel est relu par le scan, l'intention est conservée.
4. **Planifier.** Préparez des changements, des déplacements, des partages ou une tâche. Chacun est vérifié par rapport à l'index pendant que vous l'éditez.
5. **Agir.** Téléchargez le script et lancez-le vous-même, ou utilisez **Deploy**. Dans les deux cas, il fait d'abord un état des lieux et ne modifie quelque chose que sur demande.
6. **Rescanner.** Le scan suivant montre le résultat et signale une *dérive* si un élément déployé a été modifié à la main.

## Les règles

Chaque fonctionnalité suit les mêmes règles. Si vous en ajoutez une, suivez-les aussi ; l'[audit](../audit-2026-10-29.md) liste les endroits qui ne s'y conforment pas encore.

**Lecture**

1. **Les scans ne font que lire.** Un scan exécute `find`, `findmnt`, `lsblk`, `df` et consorts sous `nice`/`ionice`. Modifier un hôte est toujours une étape distincte et explicite.
2. **Les vues répondent à partir de l'index.** La navigation, les vérifications, la recherche, les panneaux Docker et Git et le planificateur n'ouvrent jamais de connexion SSH. Ce qui a été créé depuis le dernier scan apparaît après le suivant.
3. **Un parcours raté ne supprime rien.** Un flux tronqué, une erreur SSH, ou la disparition simultanée de plus de la moitié d'un point de montage laissent l'index tel quel.

**Planification**

4. **Les vérifications avant les scripts.** Chaque type de plan dispose d'une vérification qui le parcourt dans l'ordre par rapport à l'index (les étapes suivantes voient ce que les précédentes créent) et renvoie `ok`, `warn` ou `crit` pour chaque étape.
5. **Votre intention vous appartient.** Tout ce que le scan ne peut pas savoir (niveaux, protection, exports, liens, agencement) est conservé à travers les nouveaux scans et **Refresh from latest scan**.
6. **Les identifiants sont des mots sûrs.** Le texte des conceptions et des plans ne peut contenir ni caractères de contrôle ni `< > " \``, et les noms (périphériques, pools, datasets, sous-volumes) ne contiennent que ce que leurs outils acceptent : rien de ce qui est saisi ne peut sortir d'une ligne de script générée ou d'une page.

**Modification**

7. **D'abord l'état des lieux.** Un script généré lancé sans option se contente de faire un état des lieux, avec les mêmes mots partout : `ok` (déjà en place), `missing` (serait modifié) et `conflict` (bloqué). Pour modifier quelque chose, il faut une option de mode :

   | Script | Option qui modifie | Verrou supplémentaire |
   | :--- | :--- | :--- |
   | `changes-<plan>.sh` | `--apply` | `--destructive` pour le partitionnement, le formatage et l'ajout de périphérique |
   | `shares-<host>.sh` | `--apply` | |
   | `<move plan>.sh` | `--run`, `--verify`, `--cutover`, `--install` | `--cutover` seulement après une vérification sans erreur |
   | `task-<name>.sh` | `--run`, `--install`, `--uninstall` | |

   `--apply` rend un hôte conforme à une description (convergence) ; `--run` effectue une action (répétable).
8. **Idempotence.** Chaque étape regarde avant d'agir : une nouvelle exécution après un échec reprend là où elle s'était arrêtée.
9. **Rien n'est supprimé sauf si vous choisissez une étape qui supprime.** Les étapes qui suppriment l'indiquent, et sont marquées destructives lorsqu'elles peuvent faire perdre des données : effacement sécurisé et nettoyage sécurisé, miroir avec suppression, élagage des snapshots dans une tâche, réduction d'une rétention, et rétention d'une étape de sauvegarde, qui oublie des snapshots. Tout le reste conserve ce qu'il remplace. La corbeille va dans la corbeille unique de l'hôte, `.storageforge-trash/<date>/<the whole path>`, sur le disque local qui a le plus d'espace libre au moment où le script s'exécute (`SF_TRASH_HOME=/somewhere` permet de choisir l'emplacement) ; une source déplacée devient `<name>.migrated-<date>` ; un dossier transformé en sous-volume laisse son original dans la corbeille ; fstab et `smb.conf` sont sauvegardés avant chaque modification et restaurés si la vérification échoue.
10. **Destructif signifie trois verrous.** Les tâches sur les disques exigent que le périphérique soit saisi deux fois dans le plan, `--destructive` sur la ligne de commande, et que le périphérique ne soit ni monté, ni utilisé en swap, ni membre d'un RAID, de LVM ou de LUKS.
11. **Chaque script s'exécute n'importe où.** `--host [user@]host` copie le script sur cette machine et l'y exécute avec sudo. Votre agent SSH n'est transféré qu'avec `--forward-agent`.

**Confiance**

12. **Les secrets ne touchent jamais le disque en clair.** Les clés sont déchiffrées en mémoire verrouillée et confiées à un `ssh-agent` éphémère sur tmpfs. Les mots de passe des étapes de mise en place ponctuelles (installation de clé, accès de scan, accès de déploiement) passent à une seule session SSH via un assistant askpass et ne sont jamais stockés ni journalisés. *L'exception voulue par le propriétaire, pour les clés de dépôt :* un test de restauration ou une [tâche de sauvegarde](../backup-jobs.md#the-repository-key) conserve sa clé de dépôt restic, Borg ou Kopia, et une tâche de sauvegarde ses identifiants de stockage, dans un fichier lisible par root seul sur son hôte, pour que les sauvegardes planifiées continuent de tourner une fois StorageForge disparu (règle 16). Une tâche de sauvegarde peut au contraire recevoir sa clé à chaque exécution, sans qu'elle soit jamais conservée sur l'hôte.
13. **Les commandes sur les hôtes exigent un mot de passe récent.** Tout ce qui s'exécute sur un hôte depuis l'interface web redemande votre mot de passe, sauf si vous l'avez saisi dans les 5 dernières minutes.
14. **Tout est audité.** Le journal d'audit est en ajout seul et chaîné par hachage ; `audit verify` repère une ligne modifiée, supprimée ou déplacée.
15. **Un nom ne prouve rien.** Les hôtes sont liés à leurs clés d'hôte SSH et à leur identifiant de machine. Une machine qui revendique un nom indexé est refusée, et un déploiement signé ne s'exécute que sur la machine pour laquelle il a été signé.

**Indépendance**

16. **Ce que StorageForge crée lui survit.** StorageForge est un client SSH enrichi, et ses hôtes ne dépendent pas de lui. Un partage, un pool, une planification, un job, un tunnel ou une règle de pare-feu qu'il a mis en place continue de fonctionner quand le contrôleur est arrêté, et fonctionne encore si le contrôleur et sa base de données disparaissent pour de bon. Tout ce qui est installé sur un hôte est donc autonome : un script ou une unité générée embarque ses propres fonctions utilitaires et n'appelle rien sur le contrôleur dont il aurait besoin pour fonctionner. Rendre compte au contrôleur est un plus, et un hôte qui ne peut pas le joindre poursuit son travail. (Le propriétaire, 2026-11-26.) La seule exception est une tâche de sauvegarde dont la clé de dépôt est fournie à chaque exécution : c'est StorageForge qui lance chacune de ses exécutions, ses sauvegardes s'arrêtent donc tant que StorageForge est arrêté, par choix du propriétaire et comme l'indique l'étape ([Tâches de sauvegarde](../backup-jobs.md#released-at-each-run)).

## Couleurs d'état

Le graphe et la topologie colorent chaque nœud selon la règle 3-2-1 :

| Couleur | État | Signification |
| :--- | :--- | :--- |
| 🟢 | protected | Snapshots et une copie hors site validée |
| 🟡 | local-only | Un seul site, ou une copie périmée |
| 🔴 | broken | Lien cassé, cible hors ligne, pool en échec |
| gris | unknown | Pas encore de données de protection |

Les pools et les hôtes prennent le pire état de ce qu'ils contiennent. Un scan ne voit ni la synchronisation, ni les snapshots, ni la politique de sauvegarde : un hôte tout juste scanné reste donc gris tant que sa conception n'indique pas autre chose.

## Termes utilisés dans ces pages

| Terme | Signification |
| :--- | :--- |
| **Changes** (changements) | Plans de changement préparés (dossiers, btrfs, montages, disques). La CLI les appelle `plan`, car `changes` liste déjà les modifications de fichiers entre deux scans. L'API est `/api/changes`. |
| **Moves** (déplacements) | Plans de déplacement : étapes rsync, rsnapshot et miroir git entre dossiers, et étapes de sauvegarde vers un dépôt restic, Borg ou Kopia |
| **Shares** (partages) | Exports NFS et SMB dans la conception d'un hôte |
| **Tasks** (tâches) | Petits programmes construits à partir de blocs qui s'exécutent sur un hôte, à la main ou sur un timer |
| **Jobs** | Les étapes d'un plan de déplacement une fois déployées, exécutées par `storageforge-job` à partir de timers systemd |
| **Runner** | `storageforge-run`, qui vérifie et exécute en root des scripts signés sur un hôte |
