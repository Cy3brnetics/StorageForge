[English](../README.md) | [Deutsch](../de/README.md) | **Français** | [Español](../es/README.md) | [Italiano](../it/README.md)

> Ce glossaire accompagne la traduction française de la documentation de StorageForge (commit `8fee5da7`). La version anglaise fait foi.

# Glossaire de la traduction française

## Principes

- **Public visé :** administrateurs système et passionnés de homelab francophones. Le registre est technique et direct, avec le vouvoiement.
- **Inchangés :** les blocs de code, commandes, options, clés de configuration, variables d'environnement, chemins, URL, noms d'API et noms de produits (StorageForge, ZFS, Btrfs, LVM, mdadm, LUKS, SMB, NFS, SSH, Proxmox VE, TrueNAS, Tailscale, etc.). Les commentaires à l'intérieur des blocs de code restent en anglais pour que les blocs soient identiques à l'original.
- **Libellés de l'interface :** l'interface web est en anglais ; les libellés en gras (**Keys → Install on a host**, **Deploy → Set up…**, **Save design**, **I ran it: test**…) sont donc laissés tels quels pour correspondre à ce qui s'affiche à l'écran. Les noms de panneaux (**Topology**, **Scans**, **Access**, **Deploy**, **Audit**) aussi.
- **Sorties des scripts :** `ok`, `missing`, `conflict`, `warn`, `crit`, `ready` et les états de protection (`protected`, `local-only`, `broken`, `unknown`) restent en anglais, car ce sont les mots réellement affichés.
- **Typographie :** espace insécable avant `:` `;` `?` `!` et à l'intérieur des guillemets « », guillemets français, espace insécable comme séparateur de milliers (4 710). Les dates restent au format ISO (2026-11-27), comme dans l'original.

## Choix de termes

| Anglais | Français retenu | Remarque |
| :--- | :--- | :--- |
| host | hôte | |
| fleet | parc (de machines) | |
| controller | contrôleur | |
| vault | coffre | « coffre de clés » quand le contexte l'exige |
| vault secret | secret du coffre | |
| binding / bind | association / associer | une clé associée à un hôte, un glob ou un CIDR |
| scan / rescan | scan / rescanner | anglicisme courant chez les sysadmins ; « scanner » comme verbe |
| index | index | |
| design (noun) | conception | le blueprint d'un hôte ; *design* donné entre parenthèses dans Concepts |
| blueprint | blueprint | nom de format, laissé tel quel |
| planner | planificateur | l'outil de conception `/planner` |
| plan / change plan / move plan | plan / plan de changement / plan de déplacement | |
| stage (changes) | préparer | |
| apply | appliquer | |
| deploy / deployment | déployer / déploiement | |
| deploy access | accès de déploiement | |
| read-only scan access | accès de scan en lecture seule | |
| runner | runner | composant `storageforge-run`, laissé en anglais |
| job | job / tâche de sauvegarde | « job » pour les jobs déployés (`storageforge-job`) ; *backup job* = « tâche de sauvegarde » |
| task (storage task) | tâche (de stockage) | |
| schedule | planification | |
| timer (systemd) | timer | terme systemd |
| share | partage | |
| mount / mount point | montage / point de montage | |
| pool, dataset, snapshot | pool, dataset, snapshot | vocabulaire ZFS/Btrfs usuel en français |
| subvolume | sous-volume | |
| snapshot send | envoi de snapshot | |
| copy, mirror, cutover | copie, miroir, basculement | |
| retention / retention hold | rétention / verrou de rétention | |
| trash | corbeille | |
| drift | dérive | |
| report (script, verb) | faire un état des lieux / signaler | « report first » = « d'abord l'état des lieux » |
| report back (to the controller) | rendre compte | |
| check | vérification | |
| guard / guardrail | garde-fou | |
| topology / graph | topologie / graphe | |
| tier | niveau | niveaux de stockage |
| 3-2-1 protection health | état de la protection 3-2-1 | |
| health colours | couleurs d'état | |
| ransomware | rançongiciel | terme recommandé en France ; « ransomware » reste compris |
| decoy | leurre | |
| brake (host-side) | frein (côté hôte) | |
| playbook (ransomware) | procédure | « playbook » conservé quand il s'agit d'Ansible |
| key enclave | enclave de clés | |
| second lock | second verrou | |
| audit log | journal d'audit | |
| append-only, hash-chained | en ajout seul, chaîné par hachage | |
| host key / fingerprint | clé d'hôte / empreinte | |
| sign in / sign-in | se connecter / connexion | |
| session | session | |
| role / permission | rôle / permission | |
| rate-limited | limité en débit | |
| post-quantum key exchange | échange de clés post-quantique | |
| self-signed certificate | certificat autosigné | |
| loopback | interface de bouclage | |
| LAN | réseau local | |
| firewall / rule | pare-feu / règle | |
| rollback timer | minuteur de retour arrière | |
| network device | équipement réseau | |
| platform connection | connexion à une plateforme | |
| remote node | nœud distant | |
| tunnel | tunnel | |
| private network | réseau privé | |
| listener | service en écoute | |
| workload, runtime | workload, runtime | laissés en anglais (nom de la page Workloads) |
| guest (VM) | invité | |
| stack (compose) | stack | féminin : « la stack » |
| upgrade | mise à niveau | |
| remove / uninstall | retirer / désinstaller | |
| disaster recovery | reprise après sinistre | |
| troubleshooting | dépannage | |
| roadmap | feuille de route | |
| changelog | changelog | nom de fichier usuel |
| finding (audit) | constat | |
| lab / lab-tested | labo / testé en labo | |
| built, not lab-tested | construit, pas testé en labo | |
| disposable | jetable | |
| homelab | homelab | |
