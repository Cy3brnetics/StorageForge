[English](../install.md) | [Deutsch](../de/install.md) | [Français](../fr/install.md) | **Español** | [Italiano](../it/install.md)

> **Nota:** este documento es una traducción del original en inglés, [install.md](../install.md), en el commit `8fee5da7`. Si hay discrepancias, prevalece la versión inglesa.

# Instalación y configuración

Esta guía lleva una máquina recién instalada hasta un StorageForge en funcionamiento y, después, incorpora los hosts paso a paso. Cubre:

- la instalación y el primer inicio de sesión;
- el escaneo de un primer host y, después, la concesión de acceso de solo lectura y de acceso de despliegue;
- los componentes opcionales: hosts libvirt, la consola web, claves de Tailscale, alertas, copias de seguridad y nodos remotos;
- el uso sin Docker, la actualización y la desinstalación.

Cada paso indica cómo comprobar que ha funcionado. [Primeros pasos](getting-started.md) es la versión corta del mismo recorrido.

StorageForge está pensado para una LAN, detrás de su propio proxy TLS. No lo publique en Internet. La única parte que puede quedar expuesta es el [túnel para nodos remotos](../remote-nodes.md), que es opcional.

## 1. Qué se necesita

### La máquina de StorageForge

Cualquier máquina Linux que permanezca encendida: un servidor pequeño, una VM o un NAS que ejecute contenedores.

| Necesario | Notas |
| :--- | :--- |
| Docker Engine con Compose v2 | `docker compose version` muestra v2.x |
| CPU, memoria y disco | El índice crece con el número de ficheros escaneados, y sus copias de seguridad se guardan a su lado. Los índices grandes (millones de ficheros) piden más memoria y un disco rápido; consulte [PostgreSQL](#postgresql) |
| Git | Para obtener el código y para actualizar |
| Una dirección fija o un nombre DNS | Los hosts le envían informes, y su certificado lo incluye |

Necesita llegar a cada host por su puerto SSH. La interfaz web se sirve en el puerto 8443.

### Los hosts que se van a escanear

Cada host necesita:

- **Linux, con un servidor SSH y una cuenta de acceso con clave.** Para escanear no se instala nada: usa `find`, `findmnt`, `lsblk` y `df`, además de `zpool`, `btrfs`, `lvs`, `git`, `docker` o `podman` si están presentes.
- **Para que los planes y despliegues lo modifiquen:** `bash`, `sudo`, `flock`, systemd y OpenSSH 8.1 o posterior. Alpine se puede escanear, pero no admite despliegues, porque no tiene bash ni systemd.

[Hosts de destino](../target-hosts.md) enumera lo que necesita cada tipo de paso.

## 2. Instalación

### Obtener el código

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11                                           # a release; main is the latest
```

### Elegir los ajustes antes del primer arranque

Ponga los ajustes en un fichero `.env` junto a `docker-compose.yml`. Todos son opcionales. Los que conviene decidir ahora:

```bash
# .env
STORAGEFORGE_TLS_NAMES=storageforge.lan,10.0.20.10     # extra names and addresses for the self-signed certificate
STORAGEFORGE_HTTPS_PORT=8443                           # the port the web UI is published on
# STORAGEFORGE_HTTPS_BIND=127.0.0.1                    # only this machine, for a reverse proxy in front
# STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf           # refuse browsers and hosts without post-quantum key exchange
STORAGEFORGE_SCAN_INTERVAL=6h                          # rescan bound hosts this often (90m, 6h, 1d)
```

- **El proxy ofrece primero un intercambio de claves poscuántico** y sigue aceptando X25519 simple de navegadores y hosts más antiguos, y P-384 o P-256 de hosts en modo FIPS que no tienen X25519; cada uno de estos casos queda registrado como clásico. `nginx-pq-only.conf` los rechaza; [TLS poscuántico](../operations.md#post-quantum-tls) explica qué clientes quedan fuera y cómo comprobar antes los suyos.
- **El certificado se crea en el primer arranque.** Incluye el nombre de host y la dirección principal de la máquina, más `STORAGEFORGE_TLS_NAMES`, así que defina esta variable antes. Para usar su propio certificado, consulte [Certificados](../operations.md#certificates).
- **Todos los demás ajustes** están en [Operaciones → Configuración](../operations.md#configuration).

### Arrancarlo

```bash
docker compose up -d --build
docker compose ps
```

El primer arranque ejecuta el servicio de un solo uso `init-secrets` y termina. Crea tres cosas, cada una en un volumen de Docker:

- el secreto de la bóveda, que desbloquea la bóveda de claves cifrada;
- el secreto de sesión;
- el certificado autofirmado.

Para esto no hace falta nada en el host, así que un gestor de stacks como Portainer o Dockge puede desplegar la carpeta tal cual.

**Desde un stack Git en Dockhand o Komodo** (o Portainer), apunte el stack al repositorio y configure:

| Campo | Valor |
|---|---|
| Repository | `https://github.com/Cy3brnetics/StorageForge` |
| Branch | `main`, o la rama que quiera ejecutar |
| Compose file path | `storageforge-indexer/docker-compose.yml` |
| Context directory | `./storageforge-indexer/` |
| Build images on deploy | activado (`--build`): las imágenes se construyen a partir del repositorio, no se descargan |

- **Los ajustes** van en las variables de entorno del stack, no en un fichero `.env`: la herramienta solo tiene el repositorio. [`.env.example`](../../storageforge-indexer/.env.example) los enumera todos.
- **La sincronización programada y los webhooks** vuelven a desplegar con cada push a la rama, así que déjelos desactivados en `main` salvo que quiera cada commit; con cada versión nueva se ejecuta una migración.
- **Los comandos `docker compose exec …` de más abajo** se ejecutan desde el host de Docker como `docker exec storageforge-storageforge-1 …` (con `-it` cuando piden datos), o desde el terminal de la herramienta para el contenedor `storageforge`. El stack llama a su proyecto `storageforge`; si la herramienta le pone el nombre del stack, use ese nombre.

**Ha funcionado si** `docker compose ps` muestra `storageforge` y `proxy` en ejecución y en buen estado (healthy), e `init-secrets` ha terminado con código 0. Para preguntárselo a la propia aplicación:

```bash
docker compose exec storageforge storageforge-index healthcheck
```

### Hacer ya una copia de seguridad del secreto de la bóveda

Sin el secreto de la bóveda, se pierden la bóveda y todas las claves SSH que contiene. Las copias de seguridad nunca lo incluyen, y `docker compose down -v` lo borra. Cópielo en algún sitio que no sea esta máquina, por ejemplo un gestor de contraseñas:

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

### Crear el primer administrador

Una de dos:

```bash
docker compose exec storageforge storageforge-index user add admin     # prompts for a password, 12 characters or more
```

o bien dé nombre al sitio y obtenga un enlace de un solo uso, para no tener que escribir ninguna contraseña en el servidor:

```bash
docker compose exec storageforge storageforge-index site init --name home
# First admin, once and within 3 days: https://<this machine>/enroll#...
```

`site init` también configura la bóveda para que solo acepte claves generadas en ella. Consulte [Iniciar un sitio nuevo](../operations.md#starting-a-new-site).

### Iniciar sesión

Abra `https://<this machine>:8443`. La primera vez, el navegador avisará del certificado. Antes de aceptarlo, compare su huella con la que imprimió el stack:

```bash
docker compose logs init-secrets | grep -i fingerprint
```

Inicie sesión como `admin`. Añada a otras personas desde el panel **Audit** (cuentas, enlaces de invitación y roles), cada una con el rol que necesite. Consulte [Administración](../features/administration.md#accounts-and-sign-in).

## 3. Su primer host

Estos pasos son para un host, `nas-02`, en `10.0.20.5`. Funcionan igual para una flota: vincule una clave a una red en lugar de a una sola dirección.

### Crear una cuenta de escaneo en el host

En el host, como root. La cuenta no necesita contraseña ni sudo:

```bash
useradd --system --create-home --shell /bin/bash scan
install -d -m 0700 -o scan -g scan ~scan/.ssh
```

### Crear una clave en la bóveda e instalarla en el host

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

Esto imprime la clave pública. Después, una de dos:

- **Añádala al `~scan/.ssh/authorized_keys` del host** (modo 0600, propiedad de `scan`).
- **Use Keys → Install on a host** en la interfaz web. Pide la contraseña de esa cuenta una vez, confirma antes con usted la clave del host, instala la clave y comprueba que permite iniciar sesión.

### Vincularla y escanear

Una vinculación indica a qué hosts puede llegar una clave y con qué cuenta. Puede indicar un host, un patrón glob o un CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

El primer escaneo fija la clave SSH del host. Si la clave cambia más adelante, se rechaza hasta que una persona la confirme.

**Ha funcionado si:**

- El escaneo termina con `ok` y un recuento de ficheros.
- El host aparece en **Topology**, con sus discos, sistemas de ficheros y puntos de montaje.
- Al buscar el nombre de un fichero que sabe que está en él, lo encuentra.

Los hosts vinculados se vuelven a escanear cada `STORAGEFORGE_SCAN_INTERVAL`. También puede escanear desde **Scans** en la interfaz web.

### Concederle acceso de escaneo de solo lectura

Una cuenta normal solo ve lo que tiene permiso para leer, así que las carpetas de otros usuarios aparecen como ilegibles. El acceso de escaneo de solo lectura permite que el escaneo lo lea todo sin ser root, y crea la clave con la que el host firma sus escaneos. Proporciona a la cuenta de escaneo copias de `find` y `sha256sum` que pueden leer cualquier fichero y nada más. Una de dos:

- **Access → Set up read-only access** en la interfaz web. Le pide que confirme la clave del host y, después, una contraseña de sudo solo para esa sesión: la de la cuenta de escaneo o la de un administrador.
- **A mano,** desde una máquina desde la que pueda usar sudo en el host:

```bash
docker compose exec -T storageforge storageforge-index access script --host 10.0.20.5 | ssh admin@10.0.20.5 sudo sh
```

El script necesita `setcap` (`libcap2-bin` en Debian y Ubuntu, `libcap` en Fedora y RHEL).

**Ha funcionado si** el siguiente escaneo no encuentra carpetas ilegibles y `storageforge-index access signing` muestra el último escaneo del host como firmado. Consulte [Escaneo](../scanning-and-search.md#unreadable-folders-and-read-only-access).

### Concederle acceso de despliegue

Hasta ahora StorageForge solo lee. Para que pueda ejecutar planes, trabajos, recursos compartidos y tareas en el host, configure el acceso de despliegue una vez. Esto crea:

- una cuenta `storageforge-deploy` sin contraseña;
- un runner, `storageforge-run`, que solo ejecuta scripts firmados por StorageForge en los últimos diez minutos, una sola vez cada uno;
- una regla sudoers para ese runner y nada más.

Una de dos:

- **Deploy → Set up…** en la interfaz web, con una contraseña de sudo solo para esa sesión. A continuación, StorageForge vincula su clave de despliegue y comprueba que una ejecución firmada funciona.
- **A mano:**

```bash
docker compose exec storageforge storageforge-index deploy setup-script > setup.sh
scp setup.sh admin@10.0.20.5: && ssh -t admin@10.0.20.5 sudo bash setup.sh
```

Después pulse **I ran it: test** en el panel Deploy.

**Ha funcionado si** el host aparece como `ready` en **Deploy**. Todo despliegue informa primero y solo cambia algo cuando usted lo aplica. Consulte [Despliegues](../deployments.md#setting-up-deploy-access).

### Escanear el propio host de Docker

Las conexiones del contenedor a la máquina en la que se ejecuta llegan por el puente `br-sforge`, no desde la LAN. Un cortafuegos que solo permita SSH desde la LAN las descarta, y esos escaneos agotan el tiempo de espera. Con ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## 4. Componentes opcionales

### Hosts y máquinas virtuales libvirt

Un host con libvirt y acceso de despliegue se mide cada 6 horas, o al pulsar **Infrastructure → Measure now**. Sus máquinas virtuales, instantáneas, redes y pools aparecen entonces en **Infrastructure → Workloads**. Desde ahí puede:

- tomar una instantánea de una VM, modificarla, copiarla a otro host libvirt o crear una a partir de una imagen cloud;
- modificar las redes y los pools del host.

Cada una de estas acciones es un paso de un plan. Consulte [Máquinas virtuales en libvirt](../vms.md).

Para instantáneas que congelen antes los sistemas de ficheros de la VM, instale `qemu-guest-agent` en el invitado. Las VM creadas con **Create a VM here…** lo hacen cuando se marca **Install the guest agent**.

### La consola web

Un terminal en el navegador sobre un host o una VM: por SSH a través de la LAN o de Tailscale, o la consola serie de una VM.

1. **Vincule una clave para ella,** distinta de la de escaneo, con la cuenta que abrirá el terminal:

```bash
docker compose exec storageforge storageforge-index vault bind --key ops --host 10.0.20.5 --user admin --actions console
```

2. **Conceda `console.open` solo a quien lo necesite.** Los administradores lo tienen. Cada sesión vuelve a pedir la contraseña.
3. **Para conservar grabaciones,** active la grabación en el panel de administración de la página de la consola. Está desactivada hasta entonces, y la apertura y el cierre de cada sesión quedan en el registro de auditoría en cualquier caso.

Consulte [Consola](../console.md).

### Tailscale

**El stack en su tailnet.** Proporcione al stack una clave de autenticación de Tailscale y se unirá él mismo a su tailnet: la interfaz web estará entonces también en `https://storageforge.<your-tailnet>.ts.net`, con un certificado en el que confían los navegadores, y StorageForge llegará a los hosts por su dirección de Tailscale (100.x) a través de la tailnet, mientras que los hosts de la LAN siguen en la LAN. El host de Docker no necesita Tailscale.

1. En la consola de administración de Tailscale, active MagicDNS y los certificados HTTPS, y cree una clave de autenticación (no hace falta que sea reutilizable: el nodo se conserva en el volumen `sf-tailscale` tras el primer arranque; etiquétela si sus ACL usan etiquetas).
2. Proporcione la clave al stack. Con una herramienta de despliegue que solo tiene el repositorio (Dockhand, Portainer, Komodo), defina `STORAGEFORGE_TS_AUTHKEY=tskey-auth-…` en el entorno del stack, despliegue una vez y, después, elimínela y vuelva a desplegar: el nodo se conserva en el volumen `sf-tailscale`, y `docker inspect` muestra la clave mientras esté definida. Si compose se ejecuta en el host de Docker, es mejor un fichero que solo pueda leer root:

   ```bash
   sudo install -m 0600 /dev/stdin /etc/storageforge/ts-authkey <<<'tskey-auth-…'
   echo 'STORAGEFORGE_TS_AUTHKEY_FILE=/etc/storageforge/ts-authkey' >> .env
   docker compose up -d
   ```

   `STORAGEFORGE_TS_HOSTNAME` cambia el nombre (por defecto, `storageforge`).
3. `docker compose logs tailscale` indica dónde está la interfaz, o por qué no está. Sin clave, el contenedor no se une a nada y espera.

**Con el instalador.** `install.sh` hace los pasos 2 y 3: la pregunta Tailscale o, sin preguntas, `--tailscale-authkey-file ARCHIVO` (un archivo suyo o de root con modo 0600) o `STORAGEFORGE_TS_AUTHKEY`, además de `--tailscale-hostname NOMBRE` y `--no-tailscale`. La clave va a `DIR/secrets/ts-authkey` (0600, de root), nunca a `.env`, y los últimos pasos dan la dirección en la tailnet. `--answers ARCHIVO` toma todas las respuestas de una vez (líneas `KEY=VALUE`, sin contraseñas ni claves). Un nombre (`--tailscale-hostname`) sin clave no une a nada: una instalación nueva se detiene. `STORAGEFORGE_TS_AUTHKEY` gana sobre `tailscale_authkey_file` del archivo de respuestas, y `--tailscale-authkey-file` sobre ambos. Con el servicio de inicio de sesión también se inicia sesión en la dirección de la tailnet (`ts.net`): el instalador lee el nombre que comunica el nodo, lo escribe en `.env` como `STORAGEFORGE_TS_DOMAIN` y muestra las dos direcciones en los últimos pasos. Para más nombres de inicio de sesión en el mismo puerto, `--auth-domains LISTA` (`auth_domains` en el archivo de respuestas, `STORAGEFORGE_AUTH_DOMAINS`). Cada nombre tiene su propia sesión, con las mismas cuentas. El nombre de la tailnet solo se atiende a través del contenedor de Tailscale, nunca en el puerto de la LAN, y mientras `.env` indique un nombre distinto del del nodo, el contenedor no sirve la interfaz web en la tailnet. Los detalles, en el [original en inglés](../install.md#an-answers-file).

Lo que hace y lo que no hace:

- Se ejecuta en un contenedor `tailscale` que comparte la red del servidor, igual que el túnel de nodos remotos. Solo ese contenedor tiene `NET_ADMIN`; el servidor no conserva ninguno. No acepta rutas de subred, ni nodo de salida, ni DNS de la tailnet, de modo que a un host de la LAN se llega por la LAN y los nombres propios de compose siguen funcionando. Añada los hosts de la tailnet por su dirección 100.x: los nombres de la tailnet no se resuelven dentro del stack.
- Desde la tailnet solo entra la interfaz web. Una cadena en `tailscale0` descarta todo lo demás, como el puerto HTTP sin cifrar del propio servidor. Quién puede abrir siquiera la interfaz lo deciden las ACL de su tailnet y, después, el inicio de sesión de StorageForge.
- La interfaz se sigue sirviendo en la LAN en el puerto 8443. `STORAGEFORGE_HTTPS_BIND=127.0.0.1` la limita a esta máquina y a la tailnet.
- Las personas que entran por la tailnet se registran y se someten a limitación de frecuencia con la dirección del propio servidor, ya que la conexión de la tailnet llega al proxy desde dentro del stack. Los límites de inicio de sesión por cuenta se siguen aplicando.
- Con `docker/egress-firewall.sh`, el tráfico de la tailnet sale por UDP: añada `41641/udp 3478/udp` a `STORAGEFORGE_EGRESS_PORTS` para conexiones directas; si no, recurre a los relés de Tailscale por el 443.
- Para salir de la tailnet, elimine el nodo en la consola de administración y, después, ejecute `docker compose down` y `docker volume rm storageforge_sf-tailscale`.

**Unir hosts gestionados a una tailnet.** Para unir hosts a una tailnet con un paso de un plan, guarde la clave de autenticación en la bóveda y no en un plan:

```bash
docker compose exec -T storageforge storageforge-index vault secret-add tailscale-key < key.txt     # one line: the auth key
```

Después añada a un plan un paso **Join a tailnet**. Consulte [Secretos para pasos de planes](../security.md#secrets-for-plan-steps).

### Alertas

En **Deploy → Reporting and alerts**, configure:

- **Report URL:** la dirección que usan los hosts para informar de las ejecuciones de trabajos, por ejemplo `https://storageforge.lan:8443`.
- **Alert channel:** ntfy, Gotify o un webhook.

Después pulse **Test**. Consulte [Informes, alertas y deriva](../deployments.md#reporting-alerts-and-drift).

### Copias de seguridad del propio StorageForge

Cada noche a las 03:00 se hace una copia de seguridad de lo esencial en el volumen `backups`, y se conservan las 14 más recientes. Cópielas fuera de la máquina, junto con el secreto de la bóveda que guardó. La restauración se explica en [Operaciones → Copias de seguridad](../operations.md#backups), y la reconstrucción completa en otra máquina, en [Recuperación ante desastres](../disaster-recovery.md).

### Nodos remotos

Para los hosts a los que StorageForge no puede llegar directamente, como uno detrás de NAT, un nodo situado allí se conecta hacia fuera a través de un túnel. Consulte [Nodos remotos](../remote-nodes.md).

### PostgreSQL

SQLite es la opción por defecto y sirve para la mayoría de los sitios. Para índices muy grandes, construya con `--build-arg EXTRAS=postgres` y defina `STORAGEFORGE_DB=postgresql://user@host/storageforge`. Con Docker, el fichero adicional (overlay) hace ambas cosas y añade un contenedor PostgreSQL:

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

A partir de entonces, pase ambos ficheros a todos los comandos `docker compose`. Consulte [Operaciones → PostgreSQL](../operations.md#postgresql).

## 5. Sin Docker

Para desarrollo, o para una máquina sin Docker. Necesita Python 3.10 o posterior y el cliente OpenSSH, **9.0 o posterior**. Toda conexión SSH que abre StorageForge usa [intercambio de claves poscuántico](../security.md#post-quantum-key-exchange): la 8.5 es el mínimo (tiene `sntrup761x25519`), la 9.9 añade `mlkem768x25519`, y RHEL 8 (8.0), Ubuntu 20.04 (8.2) y Debian 11 (8.4) no tienen ninguno de los dos. Con la política por defecto, `strict`, un cliente más antiguo rechaza todas las conexiones, a todos los hosts, y `serve` lo avisa en una única advertencia al arrancar. Actualice OpenSSH en esa máquina o use la imagen de Docker, que trae la 10.6p1.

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

- **Iniciar sesión** requiere un proxy delante que pregunte a un servicio de inicio de sesión, defina él mismo `Remote-User` y `Remote-Groups` y envíe el secreto del proxy (abajo). Sin nada delante, nadie inicia sesión, y `serve` lo dice al arrancar.
- **La base de datos** es `~/.local/share/storageforge/index.db`.
- **El secreto de sesión:** sin `STORAGEFORGE_SESSION_SECRET`, todo el mundo pierde la sesión en cada reinicio.
- **HTTP sin cifrar** solo es aceptable en loopback. Para cualquier otro caso, ponga delante un proxy TLS y defina `STORAGEFORGE_COOKIE_SECURE=1`, `STORAGEFORGE_PROXY_HOPS=1` y `STORAGEFORGE_PROXY_HOST` con la dirección del proxy (`127.0.0.1` si se ejecuta en la misma máquina), para que nada más pueda hacerse pasar por la dirección de un cliente.
- **El intercambio de claves TLS de cada sesión** (la insignia poscuántica de la barra lateral, la auditoría de inicios de sesión, los hosts agrupados según el grupo de sus informes) solo se conoce si su proxy define él mismo `X-SF-TLS-Group` y `X-SF-TLS-Protocol` y usted define `STORAGEFORGE_PROXY_TLS_HEADERS=1`. Para nginx son dos líneas `proxy_set_header`, descritas en [TLS poscuántico](../operations.md#post-quantum-tls). Sin ellas aparece como «no conocido», que es lo que se quiere de un proxy que reenvía las cabeceras que envía el propio cliente.

### El proxy delante y su secreto

La aplicación solo cree quién ha iniciado sesión (`Remote-User`, `Remote-Groups`) a un proxy en el que confía, y **por defecto no confía en ninguno**. En una sola máquina, el proxy llega a la aplicación por loopback, que cualquier otro programa de esa máquina también puede usar, así que el proxy demuestra además quién es con un secreto que envía en `X-SF-Proxy-Auth`. Sin el secreto, `serve` se niega a confiar en loopback y lo dice al arrancar ([Seguridad](../security.md#the-sign-in-proxy)). Cree el secreto una vez, con la cuenta que ejecuta StorageForge, dé a nginx la línea que lo envía y arranque la aplicación con el proxy y el secreto:

```bash
install -d -m 0700 ~/.config/storageforge
openssl rand -base64 48 | tr -d '\n' > ~/.config/storageforge/proxy_auth && chmod 0600 ~/.config/storageforge/proxy_auth
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/nginx/storageforge-proxy-auth.conf
export STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_COOKIE_SECURE=1
export STORAGEFORGE_AUTH_PROXY_SECRET_FILE=~/.config/storageforge/proxy_auth
storageforge-index serve --listen 127.0.0.1 --port 8080
```

Las configuraciones completas de nginx y Caddy, y la alternativa de un socket Unix (`serve --listen unix:PATH`), están en la versión en inglés: [The proxy in front, and its secret](../install.md#the-proxy-in-front-and-its-secret).

## 6. Actualización

```bash
cd StorageForge/storageforge-indexer
git fetch --tags && git checkout v0.6.11          # the release you want
docker compose up -d --build
```

- **Antes de actualizar,** lea las *Upgrade notes* de esa versión en el [registro de cambios](../../CHANGELOG.md). Algunas piden volver a ejecutar el script de acceso de un host.
- **Las migraciones** se ejecutan al arrancar, y la interfaz web no está disponible mientras tanto.
- **Para recibir avisos de nuevas versiones, o que se instalen solas,** consulte [Actualizaciones](../operations.md#updates).
- **Las imágenes** se etiquetan por versión, así que `--build` crea las nuevas.

## 7. Desinstalación

- **En cada host,** retire primero el acceso de despliegue: **Deploy → Remove**, o ejecute el script con `--remove`. Después retire el acceso de solo lectura (`access script --remove`) y la cuenta de escaneo.
- **En la máquina de StorageForge:**

```bash
docker compose down        # keeps the volumes: the index, the vault and its secret
docker compose down -v     # also deletes them, with no way back
```

## Cuando algo no funciona

[Resolución de problemas](../troubleshooting.md) cubre:

- el arranque: una bóveda bloqueada, el aviso del certificado, claves no importadas;
- el escaneo: una clave de host que no coincide, carpetas ilegibles, la protección contra borrados;
- planes y despliegues: la contraseña que se vuelve a pedir, un plan que ya está en ejecución.

`docker compose logs storageforge` muestra el registro del propio servidor. La parte del host de cada despliegue está en `/var/log/storageforge/` en ese host.
