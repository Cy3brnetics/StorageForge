[English](../getting-started.md) | [Deutsch](../de/getting-started.md) | **Français** | [Español](../es/getting-started.md) | [Italiano](../it/getting-started.md)

> **Traduction.** Ce document est une traduction de l'[original anglais](../getting-started.md) au commit `8fee5da7`. En cas de divergence, c'est la version anglaise qui fait foi.

# Prise en main

StorageForge tourne dans un conteneur (l'application) derrière un conteneur nginx (TLS). Il peut aussi être lancé directement avec Python pour le développement. Cette page est le chemin court ; [Installation et configuration](install.md) est le guide complet, étape par étape, avec la façon de vérifier que chacune a fonctionné.

## Prérequis

**Sur la machine StorageForge :** Docker avec Compose v2, ou Python 3.10+ avec le client OpenSSH (`ssh`, `ssh-agent`, `ssh-add`, `ssh-keygen`), en version 9.0 ou ultérieure : par défaut, StorageForge n'utilise que l'échange de clés post-quantique, qui exige au minimum la 8.5 (`sntrup761x25519` ; 9.9 pour `mlkem768x25519`). RHEL 8, Ubuntu 20.04 et Debian 11 livrent des versions plus anciennes : avec elles, StorageForge ne se connecte à rien tant qu'OpenSSH n'est pas mis à niveau.

**Sur les hôtes que vous scannez :** un serveur SSH et les outils déjà présents dans une installation Linux : `find`, `findmnt`, `lsblk`, `df`. Il utilise aussi `zpool`, `sha256sum`, `git`, `docker` ou `podman` s'ils sont présents. Rien n'est installé pour le scan. Les déploiements ajoutent un petit runner, décrit dans [Déploiements](../deployments.md).

## Installer avec Docker

Depuis `storageforge-indexer/` :

```bash
docker compose up -d --build
docker compose exec storageforge storageforge-index user add admin
```

Le premier déploiement lance le service ponctuel `init-secrets`, qui crée le secret du coffre, le secret de session et un certificat autosigné dans des volumes Docker, puis se termine. Aucune étape n'est nécessaire sur l'hôte : un gestionnaire de stacks peut donc déployer le dépôt tel quel. Le certificat porte le nom d'hôte et l'adresse principale de la machine ; définissez `STORAGEFORGE_TLS_NAMES` avant le premier déploiement pour en ajouter d'autres. Les secrets existants dans `./secrets` sont copiés au lieu d'être remplacés.

Sauvegardez le secret du coffre ailleurs : sans lui, le coffre ne peut pas être déchiffré, et les sauvegardes ne le contiennent jamais. `docker compose down -v` le supprime.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

La deuxième commande ci-dessus demande un mot de passe (12 caractères au moins). Ouvrez `https://<this machine>:8443`, acceptez le certificat une fois (comparez l'empreinte avec celle de `docker compose logs init-secrets`), puis connectez-vous.

![Page de connexion](../images/login.jpg)

Le proxy écoute sur toutes les interfaces pour que le réseau local puisse le joindre. Pour le limiter à cette machine, définissez `STORAGEFORGE_HTTPS_BIND=127.0.0.1` dans `.env`. StorageForge n'est pas fait pour être exposé sur Internet.

## Ajouter une clé et scanner un hôte

Les clés sont rangées dans le coffre chiffré. Vous pouvez passer par le panneau **Keys** de l'interface web, ou par la CLI :

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

La commande affiche la clé publique. Ensuite, au choix :

- ajoutez-la vous-même à `~scan/.ssh/authorized_keys` sur chaque hôte, ou
- utilisez **Keys → Install on a host**, qui lance `ssh-copy-id` une fois avec le mot de passe de l'utilisateur de l'hôte, puis vérifie que la connexion par clé fonctionne.

Associez la clé aux hôtes qu'elle peut joindre. Une association peut désigner un hôte, un motif glob ou un CIDR :

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Les scans se lancent aussi depuis **Scans** dans l'interface web. Les hôtes associés sont rescannés toutes les 6 heures par défaut (`STORAGEFORGE_SCAN_INTERVAL`).

Pour importer une clé que vous avez déjà, passez-la par un pipe afin qu'elle ne soit jamais écrite sur le système de fichiers du conteneur :

```bash
docker compose exec -T storageforge storageforge-index vault add --name nas --key-file - < ~/.ssh/id_ed25519
```

Ou placez les fichiers de clés dans `./keys/` avant le démarrage : l'entrypoint importe chacun d'eux (le nom du fichier devient le nom de la clé) depuis un montage en lecture seule. Le conteneur les lit via votre groupe : rendez-les donc lisibles par le groupe (`chmod 0640 keys/*` ; lancez une fois `docker/init-secrets.sh` pour passer `keys/` lui-même en `0750`). Une clé qu'il ne peut pas lire est nommée dans le journal (`docker compose logs storageforge`).

## Scanner l'hôte Docker lui-même

Les connexions du conteneur vers son propre hôte arrivent par le bridge `br-sforge`, pas depuis le réseau local. Un pare-feu d'hôte qui n'autorise SSH que depuis le réseau local les rejette, et les scans échouent avec « Connection timed out ». Avec ufw :

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## Essayer la démo

`examples/demo/demo.sh` déroule tout de bout en bout face à un conteneur cible SSH jetable, dans un projet compose séparé, sur son propre réseau. Il génère une clé dans le coffre, l'associe, scanne la cible avec sommes de contrôle, importe la conception d'exemple `atlas` et affiche des identifiants de connexion pour `https://127.0.0.1:9443`.

```bash
examples/demo/demo.sh
```

## Sans Docker

```bash
pip install .                    # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"     # keep it; it unlocks the vault
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

La base de données se trouve par défaut dans `~/.local/share/storageforge/index.db`. Sans `STORAGEFORGE_SESSION_SECRET`, les sessions prennent fin à chaque redémarrage du serveur. Le HTTP en clair convient sur l'interface de bouclage ; pour tout le reste, placez un proxy TLS devant et définissez `STORAGEFORGE_COOKIE_SECURE=1` et `STORAGEFORGE_PROXY_HOPS=1`.

Vous pouvez aussi scanner sans le coffre, avec un fichier de clé passé en ligne de commande :

```bash
storageforge-index scan --host nas-02 --user backup --key ~/.ssh/nas
storageforge-index scan --local                      # this machine, no SSH
```

> `--host localhost`, `127.0.0.1` ou `::1` sans `--user` ni `--key` scanne aussi cette machine sans SSH, et ignore `--port`. Utilisez un autre nom ou une autre adresse pour joindre un serveur SSH sur un port de bouclage. Voir l'[audit](../audit-2026-10-29.md#cli).

## Et ensuite

- [Installation et configuration](install.md) prend le relais : accès en lecture seule et de déploiement, libvirt, la console, les alertes, les sauvegardes, la mise à niveau.
- [Concepts](concepts.md) explique comment scans, conceptions, plans et déploiements s'articulent.
- [Interface web](../web-ui.md) passe en revue les vues.
