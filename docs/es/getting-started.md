[English](../getting-started.md) | [Deutsch](../de/getting-started.md) | [Français](../fr/getting-started.md) | **Español** | [Italiano](../it/getting-started.md)

> **Nota:** este documento es una traducción del original en inglés, [getting-started.md](../getting-started.md), en el commit `8fee5da7`. Si hay discrepancias, prevalece la versión inglesa.

# Primeros pasos

StorageForge se ejecuta como un único contenedor (la aplicación) detrás de un contenedor nginx (TLS). Para desarrollo también puede ejecutarse directamente desde Python. Esta página es el camino corto; [Instalación y configuración](install.md) es la guía completa, paso a paso, con la forma de comprobar que cada paso ha funcionado.

## Requisitos

**En la máquina de StorageForge:** Docker con Compose v2, o Python 3.10+ con el cliente OpenSSH (`ssh`, `ssh-agent`, `ssh-add`, `ssh-keygen`), versión 9.0 o posterior: por defecto, StorageForge solo usa intercambio de claves poscuántico, que necesita como mínimo la 8.5 (`sntrup761x25519`; la 9.9 para `mlkem768x25519`). RHEL 8, Ubuntu 20.04 y Debian 11 incluyen versiones más antiguas, y con ellas StorageForge no se conecta a nada hasta que se actualice OpenSSH.

**En los hosts que escanee:** un servidor SSH y las herramientas que ya trae cualquier instalación de Linux: `find`, `findmnt`, `lsblk`, `df`. También usa `zpool`, `sha256sum`, `git`, `docker` o `podman` si están presentes. Para escanear no se instala nada. Los despliegues añaden un pequeño runner, descrito en [Despliegues](../deployments.md).

## Instalación con Docker

Desde `storageforge-indexer/`:

```bash
docker compose up -d --build
docker compose exec storageforge storageforge-index user add admin
```

El primer despliegue ejecuta el servicio de un solo uso `init-secrets`, que crea el secreto de la bóveda, el secreto de sesión y un certificado autofirmado en volúmenes de Docker, y termina. No hace falta ningún paso en el host, así que un gestor de stacks puede desplegar el repositorio tal cual. El certificado incluye el nombre de host y la dirección principal de la máquina; defina `STORAGEFORGE_TLS_NAMES` antes del primer despliegue para añadir otros. Los secretos que ya existan en `./secrets` se copian en lugar de sustituirse.

Haga una copia de seguridad del secreto de la bóveda en otro sitio: sin él, la bóveda no se puede descifrar, y las copias de seguridad nunca lo contienen. `docker compose down -v` lo borra.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

El segundo comando de arriba pide una contraseña (12 caracteres como mínimo). Abra `https://<this machine>:8443`, acepte el certificado una vez (compare la huella con la de `docker compose logs init-secrets`) e inicie sesión.

![Página de inicio de sesión](../images/login.jpg)

El proxy escucha en todas las interfaces para que la LAN pueda llegar a él. Para limitarlo a esta máquina, defina `STORAGEFORGE_HTTPS_BIND=127.0.0.1` en `.env`. StorageForge no está pensado para exponerse a Internet.

## Añadir una clave y escanear un host

Las claves viven en la bóveda cifrada. Puede hacerlo desde el panel **Keys** de la interfaz web o desde la CLI:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Esto imprime la clave pública. Después, una de dos:

- añádala usted mismo a `~scan/.ssh/authorized_keys` en cada host, o
- use **Keys → Install on a host**, que ejecuta `ssh-copy-id` con la contraseña del usuario del host una sola vez y comprueba después que el inicio de sesión con clave funciona.

Vincule la clave a los hosts a los que puede llegar. Una vinculación puede indicar un host, un patrón glob o un CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Los escaneos también se lanzan desde **Scans** en la interfaz web. Por defecto, los hosts vinculados se vuelven a escanear cada 6 horas (`STORAGEFORGE_SCAN_INTERVAL`).

Para importar una clave que ya tenga, pásela por una tubería para que nunca se escriba en el sistema de ficheros del contenedor:

```bash
docker compose exec -T storageforge storageforge-index vault add --name nas --key-file - < ~/.ssh/id_ed25519
```

O bien coloque los ficheros de clave en `./keys/` antes de arrancar: el entrypoint importa cada uno (el nombre del fichero pasa a ser el nombre de la clave) desde un montaje de solo lectura. El contenedor los lee a través de su grupo, así que deben ser legibles por el grupo (`chmod 0640 keys/*`; ejecute `docker/init-secrets.sh` una vez para que `keys/` quede en `0750`). Si hay una clave que no puede leer, la nombra en el registro (`docker compose logs storageforge`).

## Escanear el propio host de Docker

Las conexiones del contenedor a su propio host llegan por el puente `br-sforge`, no desde la LAN. Un cortafuegos del host que solo permita SSH desde la LAN las descarta, y los escaneos fallan con «Connection timed out». Con ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## Probar la demo

`examples/demo/demo.sh` lo ejecuta todo de principio a fin contra un contenedor desechable que hace de destino SSH, en un proyecto de compose aparte y con su propia red. Genera una clave en la bóveda, la vincula, escanea el destino con sumas de comprobación, importa el diseño de ejemplo `atlas` e imprime unas credenciales de acceso para `https://127.0.0.1:9443`.

```bash
examples/demo/demo.sh
```

## Sin Docker

```bash
pip install .                    # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"     # keep it; it unlocks the vault
storageforge-index vault init
storageforge-index user add admin
storageforge-index serve --listen 127.0.0.1 --port 8080
```

La base de datos se guarda por defecto en `~/.local/share/storageforge/index.db`. Sin `STORAGEFORGE_SESSION_SECRET`, las sesiones se cierran cada vez que se reinicia el servidor. HTTP sin cifrar es aceptable en loopback; para cualquier otro caso, ponga delante un proxy TLS y defina `STORAGEFORGE_COOKIE_SECURE=1` y `STORAGEFORGE_PROXY_HOPS=1`.

También puede escanear sin la bóveda, con un fichero de clave en la línea de comandos:

```bash
storageforge-index scan --host nas-02 --user backup --key ~/.ssh/nas
storageforge-index scan --local                      # this machine, no SSH
```

> `--host localhost`, `127.0.0.1` o `::1` sin `--user` ni `--key` también escanea esta máquina sin SSH, e ignora `--port`. Use otro nombre u otra dirección para llegar a un servidor SSH en un puerto de loopback. Consulte la [auditoría](../audit-2026-10-29.md#cli).

## Siguientes pasos

- [Instalación y configuración](install.md) continúa a partir de aquí: acceso de solo lectura y de despliegue, libvirt, la consola, alertas, copias de seguridad y actualización.
- [Conceptos](concepts.md) explica cómo encajan los escaneos, los diseños, los planes y los despliegues.
- [Interfaz web](../web-ui.md) recorre las vistas.
