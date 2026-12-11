[English](../README.md) | [Deutsch](../de/README.md) | **Français** | [Español](../es/README.md) | [Italiano](../it/README.md)

> **Traduction.** Ce document est une traduction de l'[original anglais](../README.md) au commit `8fee5da7`. En cas de divergence, c'est la version anglaise qui fait foi. Seules les pages [Installation et configuration](install.md), [Prise en main](getting-started.md) et [Concepts](concepts.md) sont traduites ; les autres liens mènent aux pages anglaises.

# Documentation de StorageForge

StorageForge cartographie, planifie et modifie le stockage d'un parc de machines Linux depuis un seul endroit. Il indexe chaque hôte via SSH, sans agent, présente ce qu'il a trouvé sous forme de topologie modifiable et de graphe, vérifie chaque plan par rapport à cet index et transforme les plans en scripts qui font d'abord un état des lieux avant de modifier quoi que ce soit. Lancez ces scripts vous-même, ou déployez-les via un runner signé sur chaque hôte.

![Vue topologie](../images/topology.jpg)

> **Aucune promesse.** Il fonctionnera probablement, mais il exécute des commandes root sur vos machines et vos équipements, n'est assorti d'aucune garantie d'aucune sorte, et aucun de ses auteurs n'est responsable s'il casse quelque chose. Gardez des sauvegardes testées et un accès qui ne dépend pas de lui, et essayez-le d'abord sur quelque chose de jetable. La version complète figure en tête du [README du projet](../../README.fr.md).

Le code se trouve dans [`storageforge-indexer/`](../../storageforge-indexer). Son [README](../../storageforge-indexer/README.md) en est la version courte ; ces pages en sont la version complète.

## Par où commencer

| Page | Contenu |
| :--- | :--- |
| [Installation et configuration](install.md) | Le guide complet : ce qu'il vous faut, les paramètres, les certificats, le premier administrateur, un premier hôte avec accès en lecture seule et de déploiement, libvirt, la console, Tailscale, les alertes, les sauvegardes, les nœuds distants, l'installation sans Docker, la mise à niveau et la désinstallation |
| [Prise en main](getting-started.md) | Installer avec Docker ou pip, créer un compte, ajouter une clé, scanner votre premier hôte, lancer la démo |
| [Concepts](concepts.md) | Comment les éléments s'articulent, et les règles que suit chaque fonctionnalité |

## Toutes les fonctionnalités

Le [guide des fonctionnalités](../features/README.md) recense chaque fonctionnalité, avec son fonctionnement et des captures d'écran issues du labo KVM. [Ce que StorageForge sait faire](../capabilities.md) couvre le même terrain sous forme d'un seul arbre, tiré du code, dont chaque feuille est une chose qu'il sait faire ; consultez-le pour savoir si une fonction existe.

## L'utiliser

| Page | Contenu |
| :--- | :--- |
| [Interface web](../web-ui.md) | Les vues, les panneaux latéraux, les menus contextuels et les autres pages accessibles depuis l'en-tête, dont [Workloads](../workloads-page.md) |
| [Planificateur](../planner.md) | L'outil de conception à `/planner` : périphériques, montages, liens, RAID, protection, export |
| [Scan et recherche](../scanning-and-search.md) | Ce qu'un scan lit, les garde-fous, la synchronisation incrémentale, l'accès en lecture seule, la découverte git et Docker, les motifs de recherche |
| [Plans et scripts](../plans-and-scripts.md) | Les changements préparés, les déplacements de données, les partages NFS/SMB et les tâches de stockage construites à partir de blocs, et les scripts qu'ils produisent |
| [Tâches de sauvegarde](../backup-jobs.md) | Des snapshots d'un dossier dans un dépôt restic, Borg ou Kopia (un dossier de l'hôte, un autre hôte StorageForge, ou un service de stockage avec des identifiants issus du coffre), la rétention vue comme une suppression, la clé du dépôt conservée sur l'hôte ou fournie à chaque exécution, les snapshots, la navigation et la restauration, la détection, l'import et la reprise des sauvegardes mises en place à la main, et les tests de restauration. Construit, pas testé en labo |
| [La page Workloads](../workloads-page.md) | Chaque conteneur et chaque VM en un seul arbre, comment le lire, les actions et l'assistant de création sous forme de plans, et les étapes Proxmox VE. Construit, pas testé en labo |
| [Modèles cloud-init](../cloud-init-templates.md) | Ce qu'une nouvelle VM reçoit au premier démarrage en plus de son compte de connexion (utilisateurs, paquets, fichiers, commandes, réseau), défini une fois puis désigné dans une étape de VM sur libvirt, Proxmox VE, Incus, l'installation de l'OS, Xen Orchestra ou TrueNAS : les champs, les versions et l'épinglage, ce que chaque système prend en charge, les secrets issus du coffre, et les vérifications. Construit, pas testé en labo |
| [Plans de changement](../change-plans.md) | Comment un plan passe de l'enregistrement à l'application (vérification, compte rendu, application depuis le compte rendu, 409 sur un plan modifié), et l'étape d'installation de runtime |
| [Connexions aux plateformes](../api-connections.md) | Proxmox VE, Backup Server et Datacenter Manager lus via leurs API : le minimum dont chaque jeton a besoin, la relecture, le certificat épinglé, et ce qu'une application web compromise peut faire avec un jeton |
| [Secrets pour les étapes de plan](../secrets.md) | Le magasin de secrets : secrets créés, affichés une seule fois, transmis à une étape par l'entrée standard du runner, renouvelés et supprimés, et ce que l'application web peut en obtenir |
| [Déploiements](../deployments.md) | L'accès de déploiement, le runner signé, les jobs déployés, les alertes et la dérive |
| [Nœuds distants](../remote-nodes.md) | Les hôtes derrière un NAT qui se connectent via un tunnel verrouillé |
| [L'agent](../agent.md) | L'agent facultatif, activé hôte par hôte : ses deux programmes, ses comptes et son unique ligne sudoers, les runtimes, les plugins signés et le manifeste, et ce qu'il peut et ne peut pas faire. Construit, pas testé en labo |
| [Systèmes de fichiers réseau et stockage distant](../network-filesystems.md) | Monter un remote rclone (avec rclone crypt par-dessus), les protocoles de l'assistant de partage au-delà de NFS et SMB (SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs, GlusterFS), et l'emplacement de chaque secret. Construit, pas testé en labo |
| [Proxmox, TrueNAS et XCP-ng](../appliances.md) | Se connecter à ces plateformes, et ce que StorageForge peut faire sur chacune |

## L'exploiter

| Page | Contenu |
| :--- | :--- |
| [Sécurité](../security.md) | Le coffre de clés, l'enclave de clés et son noyau avec le VEX qui l'accompagne, le journal d'audit, les comptes et les sessions, l'identité des hôtes, le durcissement des conteneurs |
| [Défense contre les rançongiciels](../ransomware-defense.md) | Le panneau Security : leurres, verrous de rétention, frein côté hôte, quarantaine, procédures, éléments de preuve, et ce qui a été testé ou non |
| [Exploitation](../operations.md) | Configuration, sauvegardes, certificats, rétention, journaux, mises à niveau, mises à jour des dépendances |
| [Reprise après sinistre](../disaster-recovery.md) | Ce qu'il faut conserver ailleurs, et la reconstruction sur une nouvelle machine |
| [Console](../console.md) | Un terminal sur un hôte ou une VM dans le navigateur : SSH via le réseau local ou Tailscale, ou la console série d'une VM, chaque session étant auditée et, en option, enregistrée intégralement |
| [VM sur libvirt](../vms.md) | Le panneau VM, les snapshots disque seul avec systèmes de fichiers gelés par l'agent invité, le retour arrière et la suppression, les snapshots et sauvegardes de VM planifiés, la modification d'une VM, les réseaux et pools libvirt, et la copie d'une VM telle quelle vers un autre hôte libvirt |
| [Toolbox](../toolbox.md) | Des outils issus d'un catalogue signé (WireGuard avec son gestionnaire de pairs, Cockpit, Uptime Kuma), installés sur les hôtes sous forme de plans de changement, méthode la plus sûre d'abord, avec étiquettes de risque, surcharges, désinstallation qui conserve les données, adaptateurs qui lisent l'état de chaque outil, entrées personnalisées signées sur votre propre machine, et ce que la signature du catalogue protège ou non. Construit, pas testé en labo |
| [Workloads](../workloads.md) | Stacks compose, conteneurs LXC et instances Incus avec leurs labels et règles de pare-feu, mises à jour d'images avec retour arrière, VM à partir d'ISO, conseils de placement, MAC au déploiement, Quadlets, adoption d'un workload avec dérive, stacks mises au repos, workloads gérés en externe, et exports Terraform, OpenTofu et Puppet. Construit, pas testé en labo |
| [Cloner et migrer des hôtes](../host-migration.md) | Copier un serveur ou un poste de travail entre machines physiques et VM dans n'importe quel sens, pour des tests ou une migration. Conception ; la liste des paquets est construite |
| [Hôtes cibles](../target-hosts.md) | Ce dont une machine scannée ou modifiée a besoin, et SSH pour l'envoi de snapshots |
| [Équipements réseau](../network-devices.md) | Routeurs, commutateurs et pare-feu, le langage réseau unique, les changements avec retour arrière sur l'équipement, le scanner à activer explicitement, le planificateur de gestion |
| [Pare-feu standardisé (DSL de style MikroTik)](../standardized-firewall-mikrotik.md) | La spécification d'un langage de pare-feu unique pour tous les hôtes, compilé vers chaque backend |
| [Pile réseau standardisée (DSL de style MikroTik)](../standardized-network-stack-mikrotik.md) | La spécification d'un langage unique pour toute la pile réseau, compilé vers chaque backend |
| [Carte de l'infrastructure](../infrastructure-map.md) | Réseaux, pare-feu, services en écoute, conteneurs et VM sur l'ensemble des hôtes, qui peut joindre quoi, et la planification à partir de là |
| [Labo KVM](../kvm-lab.md) | Les VM de test jetables, les niveaux de test et les distributions couvertes |
| [Dépannage](../troubleshooting.md) | Les messages courants, leurs causes et que faire |
| [Référence de la CLI](../cli-reference.md) | Chaque commande `storageforge-index` |
| [Référence de l'API](../api-reference.md) | Chaque route HTTP |
| [Base de données](../database.md) | Schéma, migrations, utilisation des index par les requêtes |

## Archives

| Page | Contenu |
| :--- | :--- |
| [Étude de consolidation du backend, 2026-11-26](../audit-2026-11-26-backend.md) | 107 endroits où des fonctionnalités embarquent leur propre copie d'un même travail, chacun vérifié par un second relecteur, et ceux laissés séparés à dessein |
| [Audit de l'interface, 2026-11-04](../audit-2026-11-04-ui.md) | Comment les écrans sont organisés et se comportent, le planificateur confronté à ce que la plateforme a appris depuis son écriture, et 41 constats avec éléments de preuve |
| [Chasse aux bugs, 2026-11-25](../bug-hunt-2026-11-25.md) | Les constats de l'audit de tout le code encore ouverts au moment de la sortie de la 0.6.0, chacun étiqueté confirmé, plausible ou non vérifié |
| [Rapports de bugs, 2026-11-10](../bug-reports-2026-11-10.md) | Six rapports de bugs et défauts d'interface, corrigés dans la 0.5.1 |
| [Validation en labo, 2026-11-01](../lab-validation-2026-11-01.md) | L'orchestration du stockage dans le labo KVM, axée sur les cas limites et la reprise |
| [Audit des tests, 2026-11-03](../test-audit-2026-11-03.md) | Ce que couvraient les suites de tests, le niveau labo et la carte des fonctionnalités ajoutés, et les bugs qu'ils ont trouvés |
| [Rapport de tests, 2026-11-16](../test-report-2026-11-16.md) | Les blocs de tests, les tests aléatoires, la couverture, les tests de charge sur SQLite et PostgreSQL, les bugs trouvés, et le plantage |
| [Audit de la défense contre les rançongiciels, 2026-11-02](../audit-2026-11-02-ransomware-defense.md) | La première implémentation de la feuille de route, ce qui n'allait pas, et ce qui a été découvert en la remplaçant |
| [Audit des fonctionnalités, 2026-11-01](../audit-2026-11-01-features.md) | Le code comparé à la documentation et éprouvé en labo, et les divergences |
| [Audit du code, 2026-11-01](../audit-2026-11-01-code.md) | Les bugs trouvés en lisant le code, et ce qui a été vérifié et jugé correct |
| [Audit de cohérence, 2026-10-29](../audit-2026-10-29.md) | Les endroits où le code, le README et les règles de [Concepts](concepts.md) divergent, relevés lors de la rédaction de ces pages |
| [Conception des déploiements](../../deployments-design.md) | La conception initiale des déploiements (2026-10-27) |
| [Paysage concurrentiel](../competitive-landscape.md) | Les outils similaires dans le secteur, la filiation de conception (inventaire du parc, plan avant changement, SSH sans agent) et une matrice de fonctionnalités |
| [Audit de sécurité, 2026-10-28](../../security-audit-2026-10-28.md) | Constats et correctifs |
| [Paramètres de sécurité](../../security-parm.md) | Le modèle de menace et la liste de contrôle de durcissement, du 2026-10-26 |
| [Feuille de route](../../notebook/Roadmap.md) | L'ordre dans lequel les constats ont été traités, jusqu'au 2026-11-01. Le plan de versions est la feuille de route ci-dessous |
| [Feuille de route : 0.7.0](../../roadmap-0.7.0.md) | La suite : les fonctionnalités qui font le même travail partagent un même backend, dans les versions 0.6.2 à 0.7.0 |
| [Feuille de route](../../roadmap.md) | Tout ce qui reste ouvert, sous 0.6.0. La feuille de route de la version 0.4.0 et les autres feuilles de route terminées ou remplacées se trouvent dans [les archives](../../archive/roadmaps/) |
| [Feuille de route interface et UX](../../archive/roadmaps/ui-ux-roadmap.md) | Le détail des points interface et UX de la feuille de route : comment les écrans doivent évoluer, dans l'ordre, et comment le planificateur grandit pour suivre la plateforme |

Ces pages sont aussi publiées comme wiki du projet, sur Forgejo et sur GitHub. Modifiez-les ici, puis construisez et poussez chacun des wikis : chaque build remplace le wiki concerné, et un lien qui ne mène nulle part l'interrompt. Les liens vers des fichiers situés hors de `docs/` prennent la forme d'adresse de l'hébergeur indiqué dans `--repo-url`.

```bash
python3 docs/build-wiki.py --push                                    # the Forgejo wiki
python3 docs/build-wiki.py --push --remote git@github.com:Cy3brnetics/StorageForge.wiki.git \
    --repo-url https://github.com/Cy3brnetics/StorageForge          # the GitHub wiki
```

GitHub ne crée le wiki d'un dépôt qu'au moment où sa première page est enregistrée dans le navigateur : ouvrez donc l'onglet Wiki et enregistrez une page une fois avant le premier push.

Les captures d'écran ont été prises sur une instance locale avec un hôte de démonstration scanné (`nas-demo`, le conteneur de `examples/demo`) et la conception d'exemple `atlas`.
