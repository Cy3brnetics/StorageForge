[English](README.md) | [Deutsch](README.de.md) | **Français** | [Español](README.es.md) | [Italiano](README.it.md)

> **Traduction.** Ce document est une traduction de l'[original anglais](README.md) dans son état du 12 décembre 2026. En cas de divergence, c'est la version anglaise qui fait foi.

# StorageForge

**Quatre branches, un seul code.** Chaque branche est `main` plus les fonctionnalités de sa ligne :

| Branche | Ce qui change | État |
| :--- | :--- | :--- |
| [`main`](https://github.com/Cy3brnetics/StorageForge/tree/main) | La base : stockage, réseau, sauvegardes, workloads et sécurité. Tout ce qui suit s'appuie dessus. | Globalement stable |
| [`mcp`](https://github.com/Cy3brnetics/StorageForge/tree/mcp) | Ajoute un [serveur MCP](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md) : les assistants IA et autres clients MCP peuvent lire l'index, demander des scans et obtenir des scripts de plan qui ne font que rendre compte. Ils ne peuvent rien modifier sur un hôte. | Construit et couvert par des tests unitaires |
| [`proxy`](https://github.com/Cy3brnetics/StorageForge/tree/proxy) | Ajoute SF Edge (aussi appelé SFProxy) : publier des services de vos réseaux locaux via un nœud de sortie choisi parmi vos propres hôtes, avec des règles d'accès qui refusent par défaut, des connexions via Authelia, un filtrage des requêtes et une carte de qui se connecte d'où. | Toutes les phases réalisées et testées unitairement, pas encore testées en laboratoire ; [vue d'ensemble](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/edge.md), [la spécification](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
| [`mcp-proxy`](https://github.com/Cy3brnetics/StorageForge/tree/mcp-proxy) | Les deux : le serveur MCP et SF Edge. | Suit `mcp` et `proxy` |

Vous hésitez ? Prenez `main`, ou la dernière version publiée. L'[installateur](#installation) accepte `--branch mcp`, `proxy` ou `mcp-proxy`.

**Le plan de contrôle auto-hébergé pour les homelabs et les petites entreprises.** Voyez, planifiez et modifiez vos serveurs Linux depuis un seul endroit : leur stockage, leur réseau, leurs sauvegardes et leurs workloads, depuis un contrôleur qui tourne sur votre propre matériel.

StorageForge se connecte à vos machines via SSH, tient un index de ce que chacune contient et transforme chaque changement en un plan que vous lisez avant qu'il ne s'exécute : partages, pools, sauvegardes, règles de pare-feu, réseaux WireGuard, conteneurs et VM. Un hôte n'a besoin de rien d'installé pour être scanné. Ce que StorageForge met en place appartient à l'hôte : cela continue de fonctionner quand le contrôleur est arrêté, et fonctionne encore si le contrôleur disparaît pour de bon.

![Vue topologie](docs/images/topology.jpg)

## En bref

**Comment ça marche**

1. **Scanner.** Il se connecte à vos hôtes Linux en SSH et lit ce qui s'y trouve avec des commandes ordinaires. Rien n'est installé sur un hôte pour le scanner.
2. **Voir.** Tout arrive dans un seul index où chercher : fichiers, disques, pools, partages, sauvegardes, réseaux, conteneurs et VM, dessinés sous forme de carte.
3. **Planifier.** Chaque changement est un plan, vérifié par rapport à cet index, que vous lisez avant que quoi que ce soit ne s'exécute.
4. **Appliquer.** Le plan devient un script qui s'exécute sur l'hôte et se contente de rendre compte tant que vous ne lui dites pas d'agir. Ce qu'il met en place est de la configuration ordinaire, qui continue de fonctionner sans StorageForge.

**Ce qu'il peut remplacer**

Dans beaucoup de homelabs et de petits sites, StorageForge peut prendre la place :

- de la page de wiki, du tableur ou du schéma dessiné à la main qui dit quel disque, quel partage et quelle sauvegarde se trouvent où ;
- des scripts de sauvegarde `rsync` et cron écrits à la main, et des vérifications que personne n'a écrites pour eux ;
- de la connexion à chaque serveur pour retrouver un fichier, un dossier en double ou ce qui a rempli un disque ;
- de l'édition à la main de `/etc/exports`, `smb.conf` et `/etc/fstab`, ou d'une interface web distincte sur chaque serveur pour son stockage et ses partages ;
- des scripts de pare-feu propres à chaque hôte et des fichiers de configuration WireGuard tenus à jour à la main ;
- d'un patchwork de scripts qui alertent sur les disques pleins, les disques défaillants et les tâches en échec ;
- d'un tableau de bord différent pour Docker, Podman, libvirt, Incus et Proxmox VE, rien que pour voir ce qui tourne où.

Il ne remplace pas les outils en dessous. Il les pilote : NFS, Samba, systemd, nftables, WireGuard, restic, Borg, ZFS, btrfs et les autres restent ceux qui font le travail.

## Ce qu'il défend

**La liberté et la maîtrise de vos propres machines et données.** C'est le but de chaque projet du même auteur, et l'objectif principal de StorageForge en découle : être aussi universel que possible, et lié à aucun système en particulier. Il fonctionne avec ce que vous utilisez déjà : distributions Linux (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), systèmes de fichiers et gestionnaires de volumes (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hyperviseurs et appliances de stockage (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker et Podman, et équipements réseau (RouterOS, OpenWrt, OPNsense, Cisco IOS). Là où il ne sait pas encore faire, la documentation le dit. Rien de ce qu'il met en place ne dépend non plus de StorageForge lui-même : cessez de l'utiliser, et tout continue de tourner comme configuration ordinaire des outils sous-jacents. La seule exception est une tâche de sauvegarde dont vous choisissez de faire libérer la clé à chaque exécution.

**Forkez-le et faites-en le vôtre.** StorageForge se veut une bonne brique de base, pas un produit fini à prendre ou à laisser tel quel. Forkez-le, allégez-le, modifiez-le ou construisez dessus pour l'adapter à vos besoins : la licence Apache vous le permet, sans avoir à demander à qui que ce soit. Les changements qui méritent d'être partagés sont les bienvenus (voir [Contribuer](CONTRIBUTING.md)), mais rien ne vous y oblige.

## À qui il s'adresse

- **Aux homelabs qui ont dépassé la machine unique :** un NAS, un hyperviseur, quelques conteneurs, un ou deux VPS, et une configuration qui vit dans l'historique du shell et la mémoire d'une seule personne.
- **Aux petites entreprises où une ou deux personnes s'occupent de l'informatique,** et qui ont besoin de savoir quelles données n'existent qu'en un seul exemplaire, qui peut joindre quoi et ce qui a changé, sans suite d'entreprise ni abonnement cloud.

## Votre infrastructure reste la vôtre

- **Auto-hébergé, sans compte à créer.** StorageForge tourne comme une stack Docker Compose sur une machine qui vous appartient, et il n'existe aucun service cloud StorageForge auquel s'inscrire. Son index de vos hôtes reste dans sa propre base de données, sur cette machine, et il ne contacte rien en dehors de votre réseau de lui-même : la vérification des nouvelles versions et chaque canal d'alerte sont désactivés tant que vous ne les avez pas configurés.
- **Des outils ordinaires, des résultats ordinaires.** Un partage qu'il crée est un partage NFS ou Samba, une planification est un timer systemd, une règle de pare-feu est une règle nftables, une sauvegarde est un dépôt restic, Borg ou Kopia. Si vous cessez d'utiliser StorageForge, il n'y a rien à migrer.
- **Open source sous [licence Apache 2.0](LICENSE).** Lisez-le, auditez-le, modifiez-le et faites-le tourner. Tout ce que décrit ce README se trouve dans le code open source.
- **Échange de clés post-quantique sur les canaux qu'il maîtrise,** X25519 hybride avec ML-KEM-1024, et des signatures doublées par ML-DSA-87. Lorsqu'un protocole tiers n'offre pas encore d'option post-quantique, l'inventaire cryptographique le liste comme une exception au lieu de le cacher. Voir [Sécurité](docs/security.md).
- **La protection des données est plus simple quand les données ne sortent pas.** Garder votre index et vos journaux sur site vous aide à respecter des obligations comme le RGPD, mais aucun outil ne vous rend conforme à lui seul, et StorageForge ne le prétend pas.

## Ce que c'est, et ce que ce n'est pas

StorageForge n'apporte aucune pile de stockage propre. Il se connecte en SSH et pilote les outils dont vos machines disposent déjà : `rsync`, `zfs`, `btrfs`, LVM, mdadm, NFS, Samba, systemd, `nft` et les autres. Un partage qu'il crée est un partage NFS ou Samba ordinaire, une planification est un timer systemd ordinaire, et une copie est un `rsync` ou un envoi de snapshot ordinaire. Ce qu'il ajoute, c'est l'automatisation : il sait ce que contient chaque hôte, confronte un plan à ces données avant toute exécution et écrit le script à votre place, pour que vous n'ayez à retenir ni les commandes ni leur ordre.

Il reprend aussi l'existant, afin que tout puisse être modifié depuis un seul endroit :

- **Agencements de disques :** un hôte scanné s'ouvre dans le planificateur comme une conception construite à partir de l'existant, avec ses disques, pools, sous-volumes, LVM, mdadm et points de montage.
- **Les partages NFS et Samba** détectés par le scan peuvent être modifiés. À l'application, l'ancienne ligne de `/etc/exports` ou de `smb.conf` est mise en commentaire après une sauvegarde, et c'est désormais le fichier propre à StorageForge qui sert le partage.
- **Les tâches rsnapshot et snapper** peuvent être importées. Elles conservent leur propre configuration et leurs timers, et StorageForge peut les lancer, les mettre en pause, restaurer à partir d'elles et modifier leur rétention.
- **Les conteneurs et les VM** peuvent être capturés sous forme de fichier compose, d'unité Quadlet, de XML libvirt ou de YAML Incus, et les relevés ultérieurs sont comparés à cette capture.
- **Paramètres du moteur Docker :** les clés que vous modifiez sont fusionnées dans le `daemon.json` existant de l'hôte, et l'ancien fichier est conservé.

Il comporte donc les mêmes risques que de lancer ces commandes vous-même, et demande les mêmes précautions. Chaque script montre ce qu'il ferait avant de faire quoi que ce soit : lisez ce compte rendu avant d'appliquer. Gardez des sauvegardes, ainsi qu'un accès à chaque machine qui ne passe pas par SSH, comme vous le feriez de toute façon. Faites-le tourner sur votre réseau local derrière son proxy TLS, pas sur Internet.

Il est publié sous la [licence Apache, version 2.0](LICENSE), sans aucune garantie, et aucun de ses auteurs n'est responsable de ce qu'il fait à vos machines ou à vos données (sections 7 et 8 de la licence). Les versions jusqu'à la 0.6.11 incluse ont été publiées sous la WTFPL, version 2, et restent disponibles sous celle-ci. Une bonne partie du code a été écrite avec l'aide de l'IA, et certaines fonctionnalités ne sont pas encore passées par le labo (voir [Comment il est testé](#comment-il-est-testé)).

## Pourquoi un plan de contrôle

Sur une poignée de machines, le stockage et le réseau ont tendance à vivre dans l'historique du shell, une vieille page de wiki et la mémoire d'une seule personne. Les questions importantes sont alors difficiles à trancher : quelles données n'existent qu'en un seul exemplaire, quels conteneurs utilisent ce dossier, cette copie tiendra-t-elle, qui peut joindre ce partage, et que se passe-t-il si ce disque manque quand la tâche s'exécute ?

Les outils de supervision montrent le taux de remplissage d'un disque. Les outils de sauvegarde copient ce que vous leur désignez. Les outils de gestion de configuration appliquent ce que vous décrivez, mais ignorent ce qui se trouve sur le disque. StorageForge fait le lien entre eux : il tient un registre consultable de ce que contient chaque hôte et vérifie chaque plan par rapport à ce registre avant que quoi que ce soit ne s'exécute.

StorageForge est développé activement et ouvertement. Il est jeune : lisez [Où en est le projet](#où-en-est-le-projet) avant de lui confier des données que vous ne pouvez pas perdre.

## Fonctionnalités

**949 fonctionnalités sont réalisées**, et 35 autres sont prévues. [Ce que StorageForge sait faire](docs/capabilities.md) les présente toutes sous forme d'un seul arbre. En résumé :

- **Fichiers :** un index de chaque hôte via SSH, où chercher par nom, taille, ancienneté, hôte ou dossier depuis l'interface web ou la CLI ; ce qui a changé entre deux scans, les dossiers en double, les données froides, l'évolution de la capacité et les journaux des hôtes ; l'inventaire Git, Docker et Podman ; des étapes sur les dossiers (créer, déplacer, mettre à la corbeille, permissions, suppression sécurisée, archives).
- **Stockage :** disques et partitions, formatage, état SMART et effacement sécurisé ; points de montage et `/etc/fstab` ; btrfs, ZFS, LVM, mdadm et LUKS, de la création d'un pool au remplacement d'un disque ; un calculateur RAID ; un planificateur qui conçoit un hôte entier et exporte des fichiers Bash, Ansible, systemd et blueprint.
- **Partages et stockage distant :** NFS, SMB, SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs et GlusterFS, serveur et clients en un seul déploiement et restreints à leurs clients ; n'importe quel remote rclone monté sur un hôte, avec rclone crypt.
- **Sauvegardes et copies :** tâches de copie, de miroir, de rotation, rsnapshot, d'archive Git et de vérification ; envois de snapshots btrfs et ZFS entre hôtes ; restic, Borg, Kopia et Proxmox Backup Server ; sauvegardes de VM planifiées et tests de restauration ; import des tâches rsnapshot et snapper existantes ; une grille de protection 3-2-1 et des avertissements de dernière copie ; des sauvegardes nocturnes de StorageForge lui-même.
- **Snapshots :** snapshots btrfs, ZFS, LVM et de VM, piles de conteneurs mises au repos, verrous, politiques de rétention et aperçu avant retour arrière.
- **Workloads :** chaque conteneur et chaque VM sur une seule page, à travers Docker, Podman, LXC, Incus, libvirt et Proxmox VE ; créer, modifier, démarrer, arrêter, prendre un snapshot, reprendre en main et supprimer, chaque fois sous forme de plan vérifié ; des VM à partir d'images cloud, d'ISO ou de disques physiques ; les runtimes installés pour vous ; exports vers Terraform, OpenTofu, Puppet et Ansible.
- **Hôtes et reconstructions :** configurations d'hôtes enregistrées, avec différences et scripts de réinstallation ; clonage et migration entre machines physiques et VM ; un second système à côté du premier ; mises à jour système sur les hôtes apt, dnf, zypper et pacman ; reprise après sinistre pour le contrôleur lui-même.
- **Réseau :** ponts, VLAN, agrégats, routes et adresses ; règles de pare-feu pour nftables, iptables, firewalld et ufw avec minuterie de retour arrière ; réseaux privés (le réseau WireGuard propre à StorageForge, WireGuard, Tailscale, Headscale, NetBird, ZeroTier, Nebula, OpenZiti, Netmaker, OpenVPN, strongSwan) ; tunnels (Cloudflare Tunnel, Pangolin, frp, ngrok) ; équipements réseau (RouterOS, OpenWrt, OPNsense, Cisco IOS) via un langage unique avec retour arrière sur l'équipement ; une carte de l'infrastructure qui dit qui peut joindre un port, ce qui est exposé et ce qui a changé.
- **Sécurité :** un centre de sécurité avec une base de durcissement, des contrôles d'intégrité et de détection et des dossiers de preuves ; des étapes de durcissement pour le noyau, SSH, SELinux et AppArmor ; une autorité de certification SSH ; rôles, clés FIDO2 et réauthentification ; un journal d'audit chaîné par hachage ; une enclave de clés facultative dans une VM ; l'analyse d'images avec Trivy, Grype et OpenSCAP ; une console web auditée.
- **Défense contre les rançongiciels :** fichiers leurres, frein côté hôte, verrous de rétention, étapes de quarantaine et d'isolement (airgap), vues du rayon d'impact et de salle blanche, playbooks et chronologie. Voir [Défense contre les rançongiciels](docs/ransomware-defense.md).
- **Secrets et clés :** un coffre chiffré de clés SSH (Argon2id, AES-256-GCM), un magasin de secrets qui les remet aux hôtes sur l'entrée standard, des clés d'hôte épinglées et des jetons d'API dont l'expiration est vérifiée.
- **Supervision et alertes :** un centre de notifications alimenté par les tâches, la dérive, les scans, les montages, les disques, les pools, les sauvegardes, les certificats et les équipements ; des canaux ntfy, Gotify, webhook, PagerDuty et SMS ; règles et anomalies dans les journaux ; SMART, CPU, mémoire, E/S, scrubs et reconstructions RAID.
- **Plans de changement et déploiements :** des étapes préparées et vérifiées qui deviennent du Bash ou de l'Ansible ; un exécuteur signé sur chaque hôte ; un ordonnanceur avec fenêtres, gigue et limites de concurrence ; détection de dérive sur tout ce qui est déployé ; nœuds distants derrière un NAT via un tunnel.
- **Edge (sur la branche `proxy`) :** publier des services locaux via une sortie choisie parmi vos propres hôtes, ou un invité derrière l'unique adresse publique d'un hôte Proxmox VE : nginx avec ModSecurity et l'OWASP CRS, des règles d'accès qui refusent par défaut, des connexions via Authelia, des certificats par ACME (HTTP-01 ou DNS-01), vos domaines et enregistrements DNS avec les sorties comme serveurs de noms, CrowdSec, téléphones et portables sur un tunnel WireGuard toujours actif, une carte des visiteurs et des alertes ; mis en place par un assistant en six étapes sous forme d'un seul plan, ou autonome et adopté plus tard. Pas encore testé en laboratoire. Voir [SF Edge](docs/edge.md).
- **Toolbox :** un catalogue signé d'outils à installer et désinstaller sur les hôtes, comme WireGuard, Caddy, Prometheus, Grafana, Uptime Kuma et Wazuh, chacun avec son exposition et son risque affichés d'abord. Voir [Toolbox](docs/toolbox.md).
- **Intégrations :** Proxmox VE, Proxmox Backup Server, TrueNAS, Xen Orchestra, Portainer, Dockhand, Komodo et Pangolin via leurs API ; exports vers NetBox, Grafana, canvas Obsidian et rapports Markdown.
- **Agent (facultatif) :** un petit agent en Rust qui se connecte de lui-même au contrôleur pour surveiller les modifications de fichiers et exécuter des plugins signés, et qui n'écoute jamais. Voir [Agent](docs/agent.md).
- **Interfaces :** une interface web avec palette de commandes, raccourcis clavier et liens profonds, et un contraste WCAG AA dans ses thèmes clair et sombre (voir [Accessibilité](ACCESSIBILITY.md)) ; une CLI complète ; une API avec les mêmes permissions que l'interface.

## Comment ça marche, étape par étape

1. **Scanner.** Une clé du coffre, associée à l'hôte, se connecte via SSH et lance des commandes ordinaires en lecture seule : `find`, `findmnt`, `lsblk`, `df`, `ip`, `ss`, `journalctl`, `zpool`, `git`, `docker` et les requêtes du gestionnaire de paquets. Il lit aussi des fichiers comme `/etc/fstab`, la configuration Samba et le `authorized_keys` de chaque compte. Un scan n'installe rien, et la seule chose qu'il laisse derrière lui est un dossier temporaire éphémère dans `/tmp`, qu'il supprime.
2. **Consulter.** La topologie, la recherche et les panneaux d'inventaire répondent à partir de l'index, sans se connecter à aucun hôte.
3. **Concevoir.** Indiquez les niveaux, la protection, les exports et les liens. Vos intentions survivent aux nouveaux scans.
4. **Planifier.** Préparez des changements, des déplacements, des partages ou une tâche. Chacun est vérifié par rapport à l'index pendant que vous l'éditez.
5. **Agir.** Téléchargez le script et lancez-le vous-même, ou déployez-le via le runner présent sur l'hôte, qui n'exécute que des scripts signés par StorageForge. Lancé sans option, un script se contente de signaler `ok`, `missing` ou `conflict`. Il ne modifie quelque chose que si vous lui passez son option de mode (`--apply`, ou `--run`, `--install` ou `--cutover` pour les déplacements et les tâches).
6. **Rescanner.** Le scan suivant montre le résultat et signale une dérive si un élément déployé a été modifié à la main.

Les règles que suit chaque fonctionnalité se trouvent dans [Concepts](docs/fr/concepts.md#les-règles).

## Ce qu'il laisse sur vos hôtes

Tout ce que StorageForge installe sur un hôte fonctionne sans lui. Les scripts et unités générés embarquent leurs propres fonctions utilitaires et n'appellent rien sur le contrôleur dont ils auraient besoin pour s'exécuter.

- **Les planifications, tâches de stockage et jobs** (copies, miroirs, rsnapshot, miroirs git, envois de snapshots, avec leurs vérifications et leurs rotations) tournent à partir de timers systemd sur l'hôte, ou de cron en l'absence de systemd. Le contrôleur ne les lance jamais. Une exécution rend compte au contrôleur si elle le peut ; sinon, le script le signale, conserve le compte rendu sur l'hôte pour le prochain scan et poursuit.
- **Les partages, montages, règles de pare-feu, réseaux privés, tunnels et le surveillant de leurres anti-rançongiciel** sont des services et des configurations ordinaires, qui redémarrent d'eux-mêmes après un reboot.
- **Les scripts installés peuvent être lus et lancés à la main.** Sans option, ils se contentent de faire un état des lieux : vous pouvez donc voir ce qu'un script ferait sans que rien d'autre ne tourne.

Certaines choses ont tout de même besoin du contrôleur, ou de quelque chose que vous conservez vous-même :

- Les nouveaux déploiements et changements, les scans, les alertes et les vues web.
- **Les clés LUKS et rclone crypt sont dans le coffre du contrôleur.** Gardez une copie hors ligne de chacune : sans elle, un hôte ne peut pas rouvrir un pool chiffré après un redémarrage si le contrôleur a disparu.
- Les certificats d'hôte de la CA SSH (90 jours) et les certificats Nebula (deux ans par défaut) sont renouvelés depuis le contrôleur.
- Sur un réseau privé dont le contrôleur est lui-même le hub, les hôtes ne peuvent plus se joindre par son intermédiaire quand il a disparu.
- Les verrous de rétention sont levés via le contrôleur. Sans lui, root doit les lever à la main sur l'hôte.

Retirer l'accès de déploiement (`storageforge-index deploy setup-script --remove`, lancé en root) supprime le compte, le runner et la règle sudo de StorageForge, et laisse en place données, partages et timers. Un job ou un envoi de snapshot qui se connecte à cet hôte depuis un autre utilise ce compte : déplacez-les ou supprimez-les d'abord. Chaque type d'élément installé par StorageForge (planifications, tâches, jobs, surveillant de leurres, agent, accès de scan) a sa propre désinstallation.

## Ce qu'il peut ouvrir sur un hôte, et ce qu'il ne peut pas

StorageForge n'ouvre jamais de port et n'assouplit jamais un pare-feu de lui-même. Chaque ouverture découle de quelque chose qu'une personne a conçu et appliqué, et le plan indique ce qu'il va ouvrir avant de s'exécuter. Les seules modifications de pare-feu qu'il fait sans que quelqu'un les applique sont des blocages : le frein anti-rançongiciel, une fois que vous l'avez armé.

- **Le scan** n'ouvre aucun port, ne modifie aucune règle de pare-feu et n'ajoute rien. Il ne voit que ce que le compte de scan peut lire.
- **L'accès de scan en lecture seule** (facultatif, mis en place une fois en root) n'ajoute aucune règle sudoers. Il ajoute un groupe, des copies de `find` et `sha256sum` capables de lire tous les fichiers sans rien écrire, une clé avec laquelle l'hôte signe ses résultats de scan, et une tâche root horaire qui collecte l'état SMART et btrfs.
- **L'accès de déploiement** (facultatif) n'ouvre aucun port et ne touche ni au pare-feu ni à `sshd_config`. Il ajoute un compte système sans mot de passe, dont la clé SSH ne peut que lancer le runner, et un fichier sudoers qui permet à ce compte d'exécuter deux choses en root : le runner, et l'ensemble fixe d'actions que les jobs utilisent pour se servir les uns les autres. Le runner vérifie sur l'hôte que chaque script a été signé par ce contrôleur, pour cet hôte, dans les dix dernières minutes, et n'a jamais été exécuté. Une clé de déploiement volée ne suffit à rien exécuter.
- **Le mot de passe sudo** que vous saisissez pour mettre en place un accès ne sert qu'à cette session SSH et n'est jamais stocké, journalisé ni audité. Il n'est envoyé qu'à un hôte dont une personne a comparé et confirmé la clé. Vous pouvez aussi lancer vous-même le script de mise en place en root.
- **Ce qui ouvre des ports quand vous l'appliquez :** les partages, les outils de la Toolbox, les réseaux privés et les tunnels. Appliquer un partage ouvre aussi son port dans le pare-feu de l'hôte : avec ufw, uniquement pour les clients que vous listez ; avec firewalld, ou si aucune adresse n'est indiquée, pour n'importe quelle source. S3, WebDAV et rclone serve écoutent sur toutes les interfaces, tout comme les outils de la Toolbox dont le rôle est de servir le réseau (WireGuard, OpenVPN, Samba, NFS, Caddy, Traefik et quelques autres). La plupart des autres outils écoutent sur l'interface de bouclage. Un tunnel peut publier un service sans ouvrir aucun port : un relevé du pare-feu ne le montrera donc pas.
- **Les règles de pare-feu et SSH** ne changent que par une étape de plan. Une règle d'autorisation sans source signifie « depuis n'importe où ». Sur les routeurs et autres équipements réseau, chaque changement commence par poser sur l'équipement lui-même un minuteur de retour arrière, qui annule le changement s'il n'est pas confirmé, même si StorageForge a disparu. Sur les hôtes Linux, ce minuteur est facultatif.
- **L'agent** est désactivé sur tous les hôtes tant que personne ne l'active. Il n'écoute jamais : il se connecte lui-même au contrôleur et ajoute une règle de pare-feu qui le limite à joindre le contrôleur. Par cette connexion, le contrôleur ne peut envoyer que des plugins que vous avez approuvés, jamais des commandes.
- **Le contrôleur** publie un seul port, 8443, en HTTPS uniquement, sur toutes les interfaces sauf si vous définissez `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Sans être connecté, on ne peut atteindre que le portail de connexion, un contrôle de santé et des points de terminaison de compte rendu qui exigent chacun leur propre jeton. Les nœuds distants (port 2222), le récepteur de l'agent (7843) et netconsole sont des modules séparés, désactivés tant que vous ne les démarrez pas.

Le point à garder en tête : dès qu'un hôte dispose de l'accès de déploiement, quiconque contrôle StorageForge et détient la permission `hosts.command` peut y exécuter ses propres commandes en root. Ce n'est rien de plus que l'accès SSH root que vous lui avez accordé, mais cela fait du contrôleur une cible à protéger. Le reste de la protection :

- **Les clés SSH sont chiffrées au repos.** Une clé dérivée du secret du coffre avec Argon2id enveloppe une clé AES-256-GCM distincte pour chaque clé SSH. Une clé n'est déchiffrée en mémoire verrouillée que lorsqu'une tâche en a besoin, confiée à un ssh-agent qui ne vit que le temps de cette tâche, puis effacée. Avec l'[enclave de clés](docs/secrets.md) facultative, une petite VM sans réseau ni disque, la clé du coffre et les clés SSH restent dans la VM et les signatures y sont faites. Les clés RSA et les clés que vous importez transitent une seule fois par le contrôleur, à l'entrée.
- **Les sauvegardes ne contiennent jamais le secret du coffre.** Conservez-le ailleurs. Activez le [second verrou](docs/security.md) et le secret seul n'ouvre plus rien.
- **Les secrets de plan** (clés d'authentification, mots de passe, jetons) restent dans le coffre jusqu'à l'application d'un plan. Ils arrivent sur l'hôte par l'entrée standard de l'exécution signée et atterrissent en mémoire sous `/run/storageforge/secrets`. Ils n'apparaissent jamais dans un plan, un script, un export, la sortie d'une exécution ni le journal d'audit.
- **Chaque action vérifie une permission.** Les rôles sont des ensembles de permissions, dont quatre sont prédéfinis. Exécuter des commandes sur les hôtes et d'autres actions sensibles redemandent votre mot de passe au bout de cinq minutes. Une clé FIDO2 peut servir à vous connecter et à confirmer les actions d'urgence. Les sessions durent 30 minutes par défaut, et les échecs de connexion sont limités en débit. Les rôles s'appliquent à l'interface web et à l'API. La CLI sur le serveur a un accès complet.
- **Clés d'hôte :** StorageForge tient son propre `known_hosts` et ignore `~/.ssh/config`. Il enregistre la clé d'un hôte au premier scan de cet hôte, et une clé modifiée est ensuite refusée. Avant d'envoyer un mot de passe ou d'ouvrir la console, une personne doit confirmer l'empreinte.
- **Le journal d'audit est en ajout seul et chaîné par hachage,** et `storageforge-index audit verify` le vérifie. Sans l'enclave, des entrées retranchées à la fin du journal ne sont pas détectées. Avec elle, elles le sont.

[Sécurité](docs/security.md) donne le tableau complet.

## Comment il est testé

- **Suite unitaire :** environ 4 710 tests répartis en trois blocs. *Light* : Python pur et l'API. *Medium* exécute les scripts Bash générés face à des outils de substitution, le planificateur, nft et iptables en mode vérification, ainsi que la vraie enclave et le vrai agent en Rust. *Heavy* utilise Chromium via Playwright, un vrai sshd, Docker, le pare-feu du noyau et WireGuard. Des tests de propriétés tournent à chaque passe light, puis de nouveau avec 2 000 exemples et une graine neuve lors d'une passe *deep*.
- **Les deux bases de données, à chaque version :** depuis la 0.6.4, chaque version passe light, medium et heavy sur SQLite et sur PostgreSQL 16. Chaque passe PostgreSQL applique toutes les migrations sur une base neuve. La mise à niveau d'une base PostgreSQL 0.5.x existante n'a pas été testée.
- **La CI** (GitHub et Forgejo) exécute chaque bloc sur les deux bases, ruff et shellcheck, zizmor sur les workflows, une vérification que le planificateur du navigateur et `capacity.py` concordent, les tests Rust des crates de l'agent et du protocole, et deux builds de l'image de l'enclave de clés pour vérifier qu'elle est reproductible. Le job d'analyse d'images (Trivy et Grype) est au rouge à cause de problèmes connus dans le noyau de l'enclave et l'image de base, en attente d'une décision.
- **Chaque fonctionnalité est reliée à ses tests :** `tests/feature_map.py` liste chaque fonctionnalité avec ses tests unitaires et ses vérifications en labo, et un test échoue si une fonctionnalité, une route ou une commande n'en a aucun.
- **Le [labo KVM](docs/kvm-lab.md)** scanne, déploie, effectue des envois entre hôtes et casse des choses sur des VM jetables sous Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux et Alpine, avec btrfs, ZFS, LVM, mdadm, LUKS et XFS, ainsi que Proxmox VE, TrueNAS, XCP-ng, RouterOS, OpenWrt et OPNsense. Il passe surtout par l'API, et une vérification charge chaque page de l'interface web. La dernière passe complète, le 2026-11-17 pour la 0.5.3, a réussi 589 vérifications, n'en a échoué aucune et en a sauté 2.
- **Pas encore testé en labo :** aucune version 0.6.x n'est passée par le labo. L'essentiel de ce qu'a apporté la 0.6.0 est seulement construit et testé unitairement, notamment la page Workloads, les connexions aux plateformes, la Toolbox, l'agent, la CA SSH, les étapes de réseau privé et une bonne partie du travail sur la sécurité, le réseau et la migration. Le [changelog](CHANGELOG.md) précise lesquels. Alpine peut être scanné, mais les déploiements y sont refusés faute de bash et de systemd.
- **Ce qu'aucun test ne vérifie encore :** un test vérifie que les scripts embarquent la boîte à outils partagée en entier, et les tests des jobs, des envois et du planificateur exécutent les vrais programmes de l'hôte sans contrôleur. Aucun test ne coupe encore le contrôleur en pleine exécution, ni ne vérifie que chaque script généré est autonome.

## Installation

**Il vous faut** une machine Linux avec Docker et Compose v2, capable de joindre vos hôtes en SSH, et des hôtes dotés d'un serveur SSH. Rien n'a besoin d'être installé sur un hôte pour le scanner. [Installation et configuration](docs/fr/install.md) est le guide complet : paramètres, certificats, premier administrateur, accès en lecture seule et de déploiement, composants facultatifs, mise à niveau et désinstallation.

**En une ligne.** Sur la machine qui fera tourner StorageForge :

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

Il clone le dépôt, bascule sur la dernière version publiée, construit et démarre la pile, attend qu'elle soit en bonne santé et affiche les étapes suivantes. Il n'installe jamais Docker à votre place. Dans un terminal, il demande d'abord l'emplacement, la branche, la base de données, le réseau, un nom affiché et un logo, le nom auquel on se connecte et le premier administrateur, les mises à jour automatiques et les fonctions à activer, puis affiche la commande qui installe de la même façon sans questions. Ajoutez `-s -- --branch mcp` (ou `proxy`, `mcp-proxy`, `main`) après `sh` pour faire tourner une branche, `--postgres` pour PostgreSQL, `--localhost` pour garder l'interface web sur cette machine, `--auth-domain NOM` pour le nom par lequel les navigateurs l'ouvrent (comme `sf.home.lan` ; par défaut, le nom complet de cette machine), `--auto-update` pour installer ensuite chaque nouvelle version signée de cette branche, et `--help` pour le reste. Relancez-le pour mettre à jour. Pour le lire d'abord : `curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh -o install.sh && less install.sh && sh install.sh`.

**Ou à la main, étape par étape :**

**1. Démarrez-le.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env   # le nom par lequel les navigateurs l'ouvrent (main et suivantes)
docker compose up -d --build
```

`v0.6.11` est la dernière version publiée. Basculez plutôt sur `main` pour ce qui a été ajouté depuis, ou sur `mcp`, `proxy` ou `mcp-proxy` pour ces fonctionnalités (voir [Où en est le projet](#où-en-est-le-projet)).

**2. Conservez le secret du coffre ailleurs.** Sans lui, les clés SSH du coffre sont illisibles, et les sauvegardes ne le contiennent jamais.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Créez le premier administrateur par un lien d'invitation, puis connectez-vous.**

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

Elle affiche un lien à usage unique, `https://storageforge.lan:8443/invite/…` (le nom de `STORAGEFORGE_AUTH_DOMAIN`), et son code QR pour un téléphone. L'installateur crée ce lien pour vous quand vous nommez l'administrateur sans donner de mot de passe, et sinon affiche cette commande dans ses dernières étapes ; si le lien est perdu ou expiré, `setup invite admin --renew --qr` en donne un nouveau. Ouvrez le lien : la page vous fait installer l'autorité web propre à ce serveur, qui signe son certificat (comparez d'abord son empreinte avec `docker compose exec storageforge storageforge-index tls state`), choisir un mot de passe, puis vous connecter au portail et ajouter un second facteur. Le code à usage unique que le portail demande pour confirmer que c'est vous s'affiche sur la page d'invitation. La page **Setup** s'ouvre ensuite : invitez d'autres personnes en lot et connectez vos serveurs en lot. (`authelia user add` crée plutôt un compte avec un mot de passe ; son code est sur `/account/code`.)

**4. Scannez un hôte.** Sur l'hôte, créez un compte `scan` sans mot de passe. Générez ensuite une clé dans le coffre et placez sa partie publique dans `~scan/.ssh/authorized_keys` sur cet hôte, ou utilisez **Keys → Install on a host**. Puis :

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

**5. Si vous le souhaitez,** donnez à l'hôte un accès de scan en lecture seule (**Access**) pour que les scans voient tous les fichiers. **Quand vous voudrez qu'il modifie des choses,** mettez en place l'accès de déploiement (**Deploy → Set up…**). Chacun demande une seule fois un mot de passe sudo, pour cette session uniquement.

Pour l'essayer sans toucher à un vrai hôte, `examples/demo/demo.sh` déroule tout le processus face à une cible SSH jetable. Sans Docker, voir [Installation et configuration → Sans Docker](docs/fr/install.md#5-sans-docker).

## Où en est le projet

- **`main` est globalement stable** (le propriétaire, 2026-12-12). C'est la base : le stockage et l'essentiel. Les correctifs y arrivent en premier, et c'est elle qu'il faut faire tourner si vous suivez une branche plutôt qu'une version publiée. « Globalement » signifie que ce que le [changelog](CHANGELOG.md) marque *built, not lab-tested* n'a toujours pas rencontré de vraie machine au labo (voir [Comment il est testé](#comment-il-est-testé)).
- La version 0.6.11 (2026-11-27) est la dernière publiée ; `main` contient davantage depuis, listé sous *Unreleased* dans le [changelog](CHANGELOG.md). Chaque branche a ses propres étiquettes de version signées : `vX.Y.Z` sur `main`, et `vX.Y.Z-mcp`, `vX.Y.Z-proxy` et `vX.Y.Z-mcp-proxy` sur les autres, toutes de la même version, pour qu'une installation de n'importe quelle branche puisse se mettre à jour seule ([Updates](docs/operations.md#updates)).
- Quatre branches sont maintenues, sur GitHub et sur le Forgejo du projet :

  Les quatre branches sont décrites [en haut de cette page](#storageforge).

  `main` est fusionnée dans les trois autres au fil de son évolution, et `mcp-proxy` reprend `mcp` et `proxy` au fil des leurs. Une fonctionnalité n'entre dans `main` que lorsque le propriétaire le décide.
- Il est prévu pour un réseau local, derrière son proxy TLS. Ne le publiez pas sur Internet. Le seul port qui peut y être exposé est celui du [tunnel pour les nœuds distants](docs/remote-nodes.md), facultatif.
- Depuis la 0.6.2, le développement suit la [feuille de route 0.7.0](roadmap-0.7.0.md) : le backend est consolidé pour que chaque travail soit fait à un seul endroit, avec des corrections au passage. Ce qui n'a pas encore rencontré un vrai équipement ou service est listé dans le [changelog](CHANGELOG.md), [roadmap.md](roadmap.md) et [progress.md](progress.md).

## S'y retrouver

| Où | Quoi |
| :--- | :--- |
| [docs/](docs/fr/README.md) | Toute la documentation, à commencer par [installation et configuration](docs/fr/install.md), [prise en main](docs/fr/getting-started.md), [concepts](docs/fr/concepts.md) et [ce que StorageForge sait faire](docs/capabilities.md) |
| [storageforge-indexer/](storageforge-indexer/README.md) | Le code |
| [CHANGELOG.md](CHANGELOG.md) | Ce qui a changé |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribuer |
| `notebook/` | Constats d'audit et feuille de route, sous forme de coffre Obsidian |
