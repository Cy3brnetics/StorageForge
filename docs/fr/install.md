[English](../install.md) | [Deutsch](../de/install.md) | **Français** | [Español](../es/install.md) | [Italiano](../it/install.md)

> **Traduction.** Ce document est une traduction de l'[original anglais](../install.md) au commit `8fee5da7`. En cas de divergence, c'est la version anglaise qui fait foi.

# Installation et configuration

Ce guide mène d'une machine vierge à un StorageForge opérationnel, puis intègre les hôtes étape par étape. Il couvre :

- l'installation et la première connexion ;
- le scan d'un premier hôte, puis l'attribution d'un accès en lecture seule et d'un accès de déploiement ;
- les composants facultatifs : hôtes libvirt, console web, clés Tailscale, alertes, sauvegardes et nœuds distants ;
- l'utilisation sans Docker, la mise à niveau et la désinstallation.

Chaque étape indique comment vérifier qu'elle a fonctionné. [Prise en main](getting-started.md) est la version courte du même parcours.

StorageForge est prévu pour un réseau local, derrière son propre proxy TLS. Ne le publiez pas sur Internet. Le seul composant qui peut y être exposé est le [tunnel pour les nœuds distants](../remote-nodes.md), facultatif.

## 1. Ce qu'il vous faut

### La machine StorageForge

N'importe quelle machine Linux allumée en permanence : un petit serveur, une VM ou un NAS qui fait tourner des conteneurs.

| Requis | Remarques |
| :--- | :--- |
| Docker Engine avec Compose v2 | `docker compose version` affiche v2.x |
| Processeur, mémoire et disque | L'index grandit avec le nombre de fichiers scannés, et ses sauvegardes sont stockées à côté. Les gros index (des millions de fichiers) demandent plus de mémoire et un disque rapide ; voir [PostgreSQL](#postgresql) |
| Git | Pour récupérer le code et pour mettre à niveau |
| Une adresse fixe ou un nom DNS | Les hôtes lui rendent compte, et son certificat porte ce nom |

Elle doit pouvoir joindre chaque hôte sur son port SSH. L'interface web est servie sur le port 8443.

### Les hôtes à scanner

Chaque hôte a besoin :

- **De Linux, avec un serveur SSH et un compte accessible par clé.** Rien n'est installé pour le scan : il utilise `find`, `findmnt`, `lsblk` et `df`, ainsi que `zpool`, `btrfs`, `lvs`, `git`, `docker` ou `podman` s'ils sont présents.
- **Pour être modifié par des plans et des déploiements :** de `bash`, `sudo`, `flock`, systemd et OpenSSH 8.1 ou ultérieur. Alpine peut être scanné mais pas recevoir de déploiement, faute de bash et de systemd.

[Hôtes cibles](../target-hosts.md) liste ce dont chaque type d'étape a besoin.

## 2. Installation

### Récupérer le code

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11                                           # a release; main is the latest
```

### Choisir les paramètres avant le premier démarrage

Placez les paramètres dans un fichier `.env` à côté de `docker-compose.yml`. Tous sont facultatifs. Ceux qui méritent d'être décidés dès maintenant :

```bash
# .env
STORAGEFORGE_TLS_NAMES=storageforge.lan,10.0.20.10     # extra names and addresses for the self-signed certificate
STORAGEFORGE_HTTPS_PORT=8443                           # the port the web UI is published on
# STORAGEFORGE_HTTPS_BIND=127.0.0.1                    # only this machine, for a reverse proxy in front
# STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf           # refuse browsers and hosts without post-quantum key exchange
STORAGEFORGE_SCAN_INTERVAL=6h                          # rescan bound hosts this often (90m, 6h, 1d)
```

- **Le proxy propose d'abord un échange de clés post-quantique** et accepte encore le X25519 classique des navigateurs et hôtes plus anciens, ainsi que P-384 ou P-256 des hôtes en mode FIPS qui n'ont pas X25519, chacun étant enregistré comme classique. `nginx-pq-only.conf` les refuse ; [TLS post-quantique](../operations.md#post-quantum-tls) indique quels clients sont alors exclus et comment vérifier les vôtres au préalable.
- **Le certificat est créé au premier démarrage.** Il porte le nom d'hôte et l'adresse principale de la machine, plus `STORAGEFORGE_TLS_NAMES` : définissez donc ce paramètre d'abord. Pour utiliser votre propre certificat, voir [Certificats](../operations.md#certificates).
- **Tous les autres paramètres** se trouvent dans [Exploitation → Configuration](../operations.md#configuration).

### Démarrer

```bash
docker compose up -d --build
docker compose ps
```

Le premier démarrage lance le service ponctuel `init-secrets`, qui se termine ensuite. Il crée trois éléments, chacun dans un volume Docker :

- le secret du coffre, qui déverrouille le coffre de clés chiffré ;
- le secret de session ;
- le certificat autosigné.

Rien n'est nécessaire sur l'hôte pour cela : un gestionnaire de stacks comme Portainer ou Dockge peut donc déployer le dossier tel quel.

**Depuis une stack Git dans Dockhand ou Komodo** (ou Portainer), faites pointer la stack vers le dépôt et renseignez :

| Champ | Valeur |
|---|---|
| Repository | `https://github.com/Cy3brnetics/StorageForge` |
| Branch | `main`, ou la branche que vous voulez faire tourner |
| Compose file path | `storageforge-indexer/docker-compose.yml` |
| Context directory | `./storageforge-indexer/` |
| Build images on deploy | activé (`--build`) : les images sont construites à partir du dépôt, pas téléchargées |

- **Les paramètres** vont dans les variables d'environnement de la stack, pas dans un fichier `.env` : l'outil ne dispose que du dépôt. [`.env.example`](../../storageforge-indexer/.env.example) les liste tous.
- **La synchronisation planifiée et les webhooks** redéploient à chaque push sur la branche : laissez-les désactivés sur `main`, sauf si vous voulez chaque commit ; une migration s'exécute à chaque nouvelle version.
- **Les commandes `docker compose exec …` ci-dessous** se lancent depuis l'hôte Docker sous la forme `docker exec storageforge-storageforge-1 …` (avec `-it` quand elles posent une question), ou depuis le terminal de l'outil pour le conteneur `storageforge`. La stack nomme son projet `storageforge` ; si l'outil lui donne plutôt le nom de la stack, utilisez ce nom.

**C'est bon si** `docker compose ps` montre `storageforge` et `proxy` en fonctionnement et en bonne santé, et que `init-secrets` s'est terminé avec le code 0. Pour interroger l'application elle-même :

```bash
docker compose exec storageforge storageforge-index healthcheck
```

### Sauvegarder le secret du coffre dès maintenant

Sans le secret du coffre, le coffre et toutes les clés SSH qu'il contient sont perdus. Les sauvegardes ne le contiennent jamais, et `docker compose down -v` le supprime. Copiez-le ailleurs que sur cette machine, par exemple dans un gestionnaire de mots de passe :

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

### Créer le premier administrateur

Au choix :

```bash
docker compose exec storageforge storageforge-index user add admin     # prompts for a password, 12 characters or more
```

ou nommez le site et récupérez plutôt un lien à usage unique, pour qu'aucun mot de passe ne soit saisi sur le serveur :

```bash
docker compose exec storageforge storageforge-index site init --name home
# First admin, once and within 3 days: https://<this machine>/enroll#...
```

`site init` configure aussi le coffre pour qu'il n'accepte que les clés générées en son sein. Voir [Démarrer un nouveau site](../operations.md#starting-a-new-site).

### Se connecter

Ouvrez `https://<this machine>:8443`. Le navigateur affiche un avertissement sur le certificat la première fois. Avant de l'accepter, comparez son empreinte avec celle affichée par la stack :

```bash
docker compose logs init-secrets | grep -i fingerprint
```

Connectez-vous en tant qu'`admin`. Ajoutez les autres personnes depuis le panneau **Audit** (comptes, liens d'invitation et rôles), chacune avec le rôle dont elle a besoin. Voir [Administration](../features/administration.md#accounts-and-sign-in).

## 3. Votre premier hôte

Ces étapes portent sur un hôte, `nas-02`, à l'adresse `10.0.20.5`. Elles fonctionnent de la même façon pour un parc : associez une clé à un réseau au lieu d'une seule adresse.

### Créer un compte de scan sur l'hôte

Sur l'hôte, en root. Le compte n'a besoin ni de mot de passe ni de sudo :

```bash
useradd --system --create-home --shell /bin/bash scan
install -d -m 0700 -o scan -g scan ~scan/.ssh
```

### Créer une clé dans le coffre et la placer sur l'hôte

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

La commande affiche la clé publique. Ensuite, au choix :

- **Ajoutez-la au fichier `~scan/.ssh/authorized_keys` de l'hôte** (mode 0600, propriétaire `scan`).
- **Utilisez Keys → Install on a host** dans l'interface web. L'outil demande une fois le mot de passe de ce compte, vous fait d'abord confirmer la clé d'hôte, installe la clé et vérifie qu'elle permet de se connecter.

### L'associer et scanner

Une association indique quels hôtes une clé peut joindre, et avec quel compte. Elle peut désigner un hôte, un motif glob ou un CIDR :

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Le premier scan enregistre la clé SSH de l'hôte. Une clé qui change par la suite est refusée tant qu'une personne ne l'a pas confirmée.

**C'est bon si :**

- Le scan se termine par `ok` et un nombre de fichiers.
- L'hôte apparaît dans **Topology**, avec ses disques, systèmes de fichiers et points de montage.
- La recherche d'un nom de fichier que vous savez présent sur l'hôte le trouve.

Les hôtes associés sont rescannés tous les `STORAGEFORGE_SCAN_INTERVAL`. Vous pouvez aussi lancer un scan depuis **Scans** dans l'interface web.

### Lui donner un accès de scan en lecture seule

Un compte ordinaire ne voit que ce qu'il a le droit de lire : les dossiers des autres utilisateurs apparaissent donc comme illisibles. L'accès de scan en lecture seule permet au scan de tout lire sans être root, et crée la clé avec laquelle l'hôte signe ses scans. Il donne au compte de scan des copies de `find` et `sha256sum` capables de lire n'importe quel fichier, et rien de plus. Au choix :

- **Access → Set up read-only access** dans l'interface web. L'outil vous demande de confirmer la clé d'hôte, puis un mot de passe sudo pour cette seule session : celui du compte de scan, ou celui d'un administrateur.
- **À la main,** depuis une machine d'où vous pouvez utiliser sudo sur l'hôte :

```bash
docker compose exec -T storageforge storageforge-index access script --host 10.0.20.5 | ssh admin@10.0.20.5 sudo sh
```

Le script a besoin de `setcap` (`libcap2-bin` sur Debian et Ubuntu, `libcap` sur Fedora et RHEL).

**C'est bon si** le scan suivant ne trouve aucun dossier illisible, et que `storageforge-index access signing` indique que le dernier scan de l'hôte est signé. Voir [Scan](../scanning-and-search.md#unreadable-folders-and-read-only-access).

### Lui donner un accès de déploiement

Jusqu'ici, StorageForge ne fait que lire. Pour lui permettre d'exécuter des plans, des jobs, des partages et des tâches sur l'hôte, mettez en place une fois pour toutes l'accès de déploiement. Cela crée :

- un compte `storageforge-deploy` sans mot de passe ;
- un runner, `storageforge-run`, qui n'exécute que des scripts signés par StorageForge dans les dix dernières minutes, une seule fois chacun ;
- une règle sudoers pour ce runner et rien d'autre.

Au choix :

- **Deploy → Set up…** dans l'interface web, avec un mot de passe sudo pour cette seule session. StorageForge associe ensuite sa clé de déploiement et démontre qu'une exécution signée fonctionne.
- **À la main :**

```bash
docker compose exec storageforge storageforge-index deploy setup-script > setup.sh
scp setup.sh admin@10.0.20.5: && ssh -t admin@10.0.20.5 sudo bash setup.sh
```

Cliquez ensuite sur **I ran it: test** dans le panneau Deploy.

**C'est bon si** l'hôte affiche `ready` sous **Deploy**. Chaque déploiement fait d'abord un état des lieux et ne modifie quelque chose que lorsque vous l'appliquez. Voir [Déploiements](../deployments.md#setting-up-deploy-access).

### Scanner l'hôte Docker lui-même

Les connexions du conteneur vers la machine sur laquelle il tourne arrivent par le bridge `br-sforge`, pas depuis le réseau local. Un pare-feu qui n'autorise SSH que depuis le réseau local les rejette, et ces scans expirent. Avec ufw :

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## 4. Composants facultatifs

### Hôtes et VM libvirt

Un hôte qui fait tourner libvirt et dispose de l'accès de déploiement est relevé toutes les 6 heures, ou via **Infrastructure → Measure now**. Ses VM, snapshots, réseaux et pools apparaissent alors sous **Infrastructure → Workloads**. De là, vous pouvez :

- prendre un snapshot d'une VM, la modifier, la copier vers un autre hôte libvirt, ou en créer une à partir d'une image cloud ;
- modifier les réseaux et les pools de l'hôte.

Chacune de ces actions est une étape de plan. Voir [VM sur libvirt](../vms.md).

Pour des snapshots qui gèlent d'abord les systèmes de fichiers d'une VM, installez `qemu-guest-agent` dans l'invité. Les VM créées avec **Create a VM here…** le font lorsque **Install the guest agent** est coché.

### La console web

Un terminal dans le navigateur sur un hôte ou une VM : via SSH par le réseau local ou Tailscale, ou la console série d'une VM.

1. **Associez-lui une clé,** distincte de la clé de scan, pour le compte sur lequel le terminal s'ouvre :

```bash
docker compose exec storageforge storageforge-index vault bind --key ops --host 10.0.20.5 --user admin --actions console
```

2. **N'accordez `console.open` qu'à ceux qui en ont besoin.** Les administrateurs l'ont. Chaque session redemande le mot de passe.
3. **Pour conserver des enregistrements,** activez l'enregistrement dans le panneau d'administration de la page console. Il est désactivé par défaut, et l'ouverture et la fermeture de chaque session figurent dans le journal d'audit dans tous les cas.

Voir [Console](../console.md).

### Tailscale

**La stack sur votre tailnet.** Donnez à la stack une clé d'authentification Tailscale et elle rejoint elle-même votre tailnet : l'interface web est alors aussi accessible à `https://storageforge.<your-tailnet>.ts.net` avec un certificat reconnu par les navigateurs, et StorageForge joint les hôtes par leur adresse Tailscale (100.x) via le tailnet, tandis que les hôtes du réseau local restent joints par le réseau local. L'hôte Docker n'a pas besoin de Tailscale.

1. Dans la console d'administration Tailscale, activez MagicDNS et les certificats HTTPS, et créez une clé d'authentification (inutile qu'elle soit réutilisable : le nœud est conservé dans le volume `sf-tailscale` après le premier démarrage ; étiquetez-la si vos ACL utilisent des tags).
2. Donnez la clé à la stack. Avec un outil de déploiement qui ne dispose que du dépôt (Dockhand, Portainer, Komodo), définissez `STORAGEFORGE_TS_AUTHKEY=tskey-auth-…` dans l'environnement de la stack, déployez une fois, puis retirez-la et redéployez : le nœud est conservé dans le volume `sf-tailscale`, et `docker inspect` affiche la clé tant qu'elle est définie. Là où compose tourne sur l'hôte Docker, un fichier lisible par root seul est préférable :

   ```bash
   sudo install -m 0600 /dev/stdin /etc/storageforge/ts-authkey <<<'tskey-auth-…'
   echo 'STORAGEFORGE_TS_AUTHKEY_FILE=/etc/storageforge/ts-authkey' >> .env
   docker compose up -d
   ```

   `STORAGEFORGE_TS_HOSTNAME` change le nom (par défaut `storageforge`).
3. `docker compose logs tailscale` indique où se trouve l'interface, ou pourquoi elle n'est pas disponible. Sans clé, le conteneur ne rejoint rien et attend.

**Avec l'installateur.** `install.sh` fait les étapes 2 et 3 : la question Tailscale ou, sans questions, `--tailscale-authkey-file FICHIER` (un fichier à vous ou à root, en mode 0600) ou `STORAGEFORGE_TS_AUTHKEY`, ainsi que `--tailscale-hostname NOM` et `--no-tailscale`. La clé va dans `DIR/secrets/ts-authkey` (0600, à root), jamais dans `.env`, et les dernières étapes donnent l'adresse sur le tailnet. `--answers FICHIER` prend toutes les réponses d'un coup (des lignes `KEY=VALUE`, sans mot de passe ni clé). Un nom (`--tailscale-hostname`) sans clé ne rejoint rien : une nouvelle installation s'arrête. `STORAGEFORGE_TS_AUTHKEY` l'emporte sur `tailscale_authkey_file` du fichier de réponses, et `--tailscale-authkey-file` sur les deux. Avec le service de connexion, on se connecte aussi à l'adresse du tailnet (`ts.net`) : l'installateur lit le nom que le nœud annonce, l'écrit dans `.env` sous `STORAGEFORGE_TS_DOMAIN` et affiche les deux adresses dans les dernières étapes. Pour d'autres noms de connexion sur le même port, `--auth-domains LISTE` (`auth_domains` dans le fichier de réponses, `STORAGEFORGE_AUTH_DOMAINS`). Chaque nom a sa propre session, avec les mêmes comptes. Le nom du tailnet n'est servi que par le conteneur Tailscale, jamais sur le port du LAN, et tant que `.env` donne un autre nom que celui du nœud, le conteneur ne sert pas l'interface web sur le tailnet. Les détails sont dans l'[original anglais](../install.md#an-answers-file).

Ce qu'il fait et ne fait pas :

- Il tourne dans un conteneur `tailscale` qui partage le réseau du serveur, comme le tunnel des nœuds distants. Seul ce conteneur détient `NET_ADMIN` ; le serveur n'en a aucun. Il ne prend ni routes de sous-réseau, ni nœud de sortie, ni DNS du tailnet : un hôte du réseau local est donc joint par le réseau local, et les noms propres à compose continuent de fonctionner. Ajoutez les hôtes du tailnet par leur adresse 100.x : les noms du tailnet ne sont pas résolus à l'intérieur de la stack.
- Depuis le tailnet, seule l'interface web entre. Une chaîne sur `tailscale0` rejette tout le reste, comme le port HTTP en clair du serveur lui-même. Qui peut ouvrir l'interface relève d'abord des ACL de votre tailnet, puis de la connexion à StorageForge.
- L'interface reste servie sur le réseau local, sur le port 8443. `STORAGEFORGE_HTTPS_BIND=127.0.0.1` la limite à cette machine et au tailnet.
- Les personnes qui arrivent par le tailnet sont journalisées et limitées en débit sous l'adresse propre du serveur, puisque la connexion du tailnet atteint le proxy depuis l'intérieur de la stack. Les limites de connexion par compte s'appliquent toujours.
- Avec `docker/egress-firewall.sh`, le trafic du tailnet sort en UDP : ajoutez `41641/udp 3478/udp` à `STORAGEFORGE_EGRESS_PORTS` pour des connexions directes, sinon il se rabat sur les relais de Tailscale via le port 443.
- Pour quitter le tailnet, supprimez le nœud dans la console d'administration, puis lancez `docker compose down` et `docker volume rm storageforge_sf-tailscale`.

**Faire rejoindre un tailnet aux hôtes gérés.** Pour faire rejoindre un tailnet à des hôtes via une étape de plan, conservez la clé d'authentification dans le coffre plutôt que dans un plan :

```bash
docker compose exec -T storageforge storageforge-index vault secret-add tailscale-key < key.txt     # one line: the auth key
```

Ajoutez ensuite une étape **Join a tailnet** à un plan. Voir [Secrets pour les étapes de plan](../security.md#secrets-for-plan-steps).

### Alertes

Sous **Deploy → Reporting and alerts**, renseignez :

- **Report URL :** l'adresse que les hôtes utilisent pour rendre compte des exécutions de jobs, par exemple `https://storageforge.lan:8443`.
- **Alert channel :** ntfy, Gotify ou un webhook.

Cliquez ensuite sur **Test**. Voir [Comptes rendus, alertes et dérive](../deployments.md#reporting-alerts-and-drift).

### Sauvegardes de StorageForge lui-même

Une sauvegarde de l'essentiel s'exécute chaque nuit à 03:00 dans le volume `backups`, et les 14 plus récentes sont conservées. Copiez-les hors de la machine, avec le secret du coffre que vous avez mis de côté. La restauration est décrite dans [Exploitation → Sauvegardes](../operations.md#backups), et une reconstruction complète ailleurs dans [Reprise après sinistre](../disaster-recovery.md).

### Nœuds distants

Pour les hôtes que StorageForge ne peut pas joindre directement, par exemple un hôte derrière un NAT, un nœud sur place se connecte vers l'extérieur via un tunnel. Voir [Nœuds distants](../remote-nodes.md).

### PostgreSQL

SQLite est la base par défaut et convient à la plupart des sites. Pour les très gros index, construisez avec `--build-arg EXTRAS=postgres` et définissez `STORAGEFORGE_DB=postgresql://user@host/storageforge`. Avec Docker, le fichier d'overlay fait les deux et ajoute un conteneur PostgreSQL :

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Passez ensuite les deux fichiers à chaque commande `docker compose`. Voir [Exploitation → PostgreSQL](../operations.md#postgresql).

## 5. Sans Docker

Pour le développement, ou une machine sans Docker. Il vous faut Python 3.10 ou ultérieur et le client OpenSSH, **en version 9.0 ou ultérieure**. Chaque connexion SSH ouverte par StorageForge utilise l'[échange de clés post-quantique](../security.md#post-quantum-key-exchange) : la 8.5 est le minimum (elle a `sntrup761x25519`), la 9.9 ajoute `mlkem768x25519`, et RHEL 8 (8.0), Ubuntu 20.04 (8.2) et Debian 11 (8.4) n'ont ni l'un ni l'autre. Avec la politique `strict` par défaut, un client plus ancien refuse toutes les connexions, vers tous les hôtes, et `serve` le signale par un avertissement au démarrage. Mettez OpenSSH à niveau sur cette machine, ou utilisez l'image Docker, qui embarque la 10.6p1.

```bash
cd StorageForge/storageforge-indexer
python3 -m venv .venv && . .venv/bin/activate
pip install .                                                   # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"   # keep it: it unlocks the vault
export STORAGEFORGE_SESSION_SECRET="$(openssl rand -base64 48)"
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

- **La connexion** demande un proxy devant qui interroge un service de connexion, définit lui-même `Remote-User` et `Remote-Groups` et envoie le secret du proxy (ci-dessous). Sans rien devant, personne n'est connecté, et `serve` le dit au démarrage.
- **La base de données** est `~/.local/share/storageforge/index.db`.
- **Le secret de session :** sans `STORAGEFORGE_SESSION_SECRET`, tout le monde est déconnecté à chaque redémarrage.
- **Le HTTP en clair** ne convient que sur l'interface de bouclage. Pour tout le reste, placez un proxy TLS devant et définissez `STORAGEFORGE_COOKIE_SECURE=1`, `STORAGEFORGE_PROXY_HOPS=1` et `STORAGEFORGE_PROXY_HOST` à l'adresse du proxy (`127.0.0.1` s'il tourne sur la même machine), afin que rien d'autre ne puisse se faire passer pour une adresse client.
- **L'échange de clés TLS de chaque session** (le badge post-quantique de la barre latérale, l'audit des connexions, les hôtes classés selon le groupe de leurs comptes rendus) n'est connu que si votre proxy définit lui-même `X-SF-TLS-Group` et `X-SF-TLS-Protocol` et que vous définissez `STORAGEFORGE_PROXY_TLS_HEADERS=1`. Pour nginx, cela représente deux lignes `proxy_set_header`, décrites dans [TLS post-quantique](../operations.md#post-quantum-tls). Sans elles, il apparaît comme « not known », ce qui est le comportement souhaité avec un proxy qui transmet tels quels les en-têtes fournis par le client.

### Le proxy devant, et son secret

L'application ne croit qui est connecté (`Remote-User`, `Remote-Groups`) que d'un proxy auquel elle fait confiance, et **par défaut elle n'en croit aucun**. Sur une seule machine, le proxy atteint l'application par l'interface de bouclage, que tout autre programme de la machine peut aussi utiliser : le proxy prouve donc en plus qui il est avec un secret qu'il envoie dans `X-SF-Proxy-Auth`. Sans ce secret, `serve` refuse de faire confiance au bouclage et le dit au démarrage ([Sécurité](../security.md#the-sign-in-proxy)). Créez le secret une fois, avec le compte qui exécute StorageForge, donnez à nginx la ligne qui l'envoie, puis démarrez l'application avec le proxy et le secret :

```bash
install -d -m 0700 ~/.config/storageforge
openssl rand -base64 48 | tr -d '\n' > ~/.config/storageforge/proxy_auth && chmod 0600 ~/.config/storageforge/proxy_auth
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/nginx/storageforge-proxy-auth.conf
export STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_COOKIE_SECURE=1
export STORAGEFORGE_AUTH_PROXY_SECRET_FILE=~/.config/storageforge/proxy_auth
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Les configurations complètes pour nginx et Caddy, ainsi que l'alternative d'un socket Unix (`serve --listen unix:PATH`), se trouvent dans la version anglaise : [The proxy in front, and its secret](../install.md#the-proxy-in-front-and-its-secret).

## 6. Mise à niveau

```bash
cd StorageForge/storageforge-indexer
git fetch --tags && git checkout v0.6.11          # the release you want
docker compose up -d --build
```

- **Avant une mise à niveau,** lisez ses *Upgrade notes* dans le [changelog](../../CHANGELOG.md). Certaines demandent de relancer le script d'accès d'un hôte.
- **Les migrations** s'exécutent au démarrage, et l'interface web est indisponible pendant ce temps.
- **Pour être averti des nouvelles versions, ou les faire installer automatiquement,** voir [Mises à jour](../operations.md#updates).
- **Les images** sont étiquetées par version : `--build` construit donc les nouvelles.

## 7. Désinstallation

- **Sur chaque hôte,** retirez d'abord l'accès de déploiement : **Deploy → Remove**, ou lancez le script avec `--remove`. Retirez ensuite l'accès en lecture seule (`access script --remove`) et le compte de scan.
- **Sur la machine StorageForge :**

```bash
docker compose down        # keeps the volumes: the index, the vault and its secret
docker compose down -v     # also deletes them, with no way back
```

## Quand quelque chose ne fonctionne pas

[Dépannage](../troubleshooting.md) couvre :

- le démarrage : coffre verrouillé, avertissement de certificat, clés non importées ;
- le scan : clé d'hôte non concordante, dossiers illisibles, garde-fou contre les suppressions ;
- les plans et déploiements : mot de passe redemandé, plan déjà en cours.

`docker compose logs storageforge` affiche le journal du serveur lui-même. Le côté hôte de chaque déploiement se trouve dans `/var/log/storageforge/` sur l'hôte concerné.
