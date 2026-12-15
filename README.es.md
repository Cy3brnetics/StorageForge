[English](README.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | **Español** | [Italiano](README.it.md)

> **Nota:** este documento es una traducción del original en inglés, [README.md](README.md), en su versión del 12 de diciembre de 2026. Si hay discrepancias, prevalece la versión inglesa.

# StorageForge

**Cuatro ramas, un solo código.** Cada rama es `main` más las funciones de su fila:

| Rama | Qué cambia | Estado |
| :--- | :--- | :--- |
| [`main`](https://github.com/Cy3brnetics/StorageForge/tree/main) | La base: almacenamiento, red, copias de seguridad, cargas de trabajo y seguridad. Todo lo demás se construye sobre ella. | Mayoritariamente estable |
| [`mcp`](https://github.com/Cy3brnetics/StorageForge/tree/mcp) | Añade un [servidor MCP](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): los asistentes de IA y otros clientes MCP pueden leer el índice, pedir escaneos y obtener scripts de plan que solo informan. No pueden cambiar nada en un host. | Construida y con pruebas unitarias |
| [`proxy`](https://github.com/Cy3brnetics/StorageForge/tree/proxy) | Añade SF Edge (también llamado SFProxy): publicar servicios de sus redes locales a través de un nodo de salida que usted elige entre sus propios hosts, con reglas de acceso que deniegan por defecto, inicios de sesión con Authelia, filtrado de peticiones y un mapa de quién se conecta desde dónde. | Todas las fases construidas y con pruebas unitarias, sin probar aún en el laboratorio; [resumen](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/edge.md), [la especificación](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
| [`mcp-proxy`](https://github.com/Cy3brnetics/StorageForge/tree/mcp-proxy) | Ambas: el servidor MCP y SF Edge. | Sigue a `mcp` y `proxy` |

¿No está seguro? Use `main`, o la última versión publicada. El [instalador](#instalación) acepta `--branch mcp`, `proxy` o `mcp-proxy`.

**El plano de control autoalojado para homelabs y pequeñas empresas.** Vea, planifique y modifique sus servidores Linux desde un único sitio: su almacenamiento, su red, sus copias de seguridad y sus cargas de trabajo, desde un controlador que se ejecuta en su propio hardware.

StorageForge se conecta a sus máquinas por SSH, mantiene un índice de lo que contiene cada una y convierte cada cambio en un plan que usted lee antes de que se ejecute: recursos compartidos, pools, copias de seguridad, reglas de cortafuegos, redes WireGuard, contenedores y máquinas virtuales. No hace falta instalar nada en un host para escanearlo. Lo que StorageForge configura pertenece al host: sigue funcionando cuando el controlador está apagado, y sigue funcionando aunque el controlador desaparezca para siempre.

![Vista de topología](docs/images/topology.jpg)

## De un vistazo

**Cómo funciona**

1. **Escanear.** Se conecta a sus hosts Linux por SSH y lee lo que hay con comandos corrientes. No se instala nada en un host para escanearlo.
2. **Ver.** Todo acaba en un único índice en el que buscar: ficheros, discos, pools, recursos compartidos, copias de seguridad, redes, contenedores y máquinas virtuales, dibujados como un mapa.
3. **Planificar.** Cada cambio es un plan, comprobado contra ese índice, que usted lee antes de que se ejecute nada.
4. **Aplicar.** El plan se convierte en un script que se ejecuta en el host y solo informa hasta que usted le dice que actúe. Lo que configura es configuración corriente, que sigue funcionando sin StorageForge.

**Qué puede sustituir**

En muchos homelabs y sitios pequeños, StorageForge puede ocupar el lugar de:

- la página de wiki, la hoja de cálculo o el diagrama dibujado a mano que dice qué disco, qué recurso compartido y qué copia de seguridad está dónde;
- los scripts de copia de seguridad con `rsync` y cron escritos a mano, y las comprobaciones que nadie escribió para ellos;
- entrar en cada servidor para encontrar un fichero, una carpeta duplicada o qué llenó un disco;
- editar a mano `/etc/exports`, `smb.conf` y `/etc/fstab`, o un panel web distinto en cada servidor para su almacenamiento y sus recursos compartidos;
- scripts de cortafuegos por host y ficheros de configuración de WireGuard sincronizados a mano;
- un mosaico de scripts que avisan de discos llenos, unidades que fallan y trabajos fallidos;
- un panel distinto para Docker, Podman, libvirt, Incus y Proxmox VE solo para ver qué se ejecuta dónde.

No sustituye a las herramientas de debajo. Las maneja: NFS, Samba, systemd, nftables, WireGuard, restic, Borg, ZFS, btrfs y las demás siguen siendo las que hacen el trabajo.

## Lo que defiende

**Libertad y control sobre sus propias máquinas y datos.** Ese es el objetivo de cada proyecto del mismo autor, y de él nace el objetivo principal de StorageForge: ser tan universal como sea posible y no estar atado a ningún sistema. Funciona con lo que usted ya usa: distribuciones Linux (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), sistemas de archivos y gestores de volúmenes (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hipervisores y appliances de almacenamiento (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker y Podman, y equipos de red (RouterOS, OpenWrt, OPNsense, Cisco IOS). Donde todavía no llega, la documentación lo dice. Nada de lo que configura depende tampoco del propio StorageForge: deje de usarlo y todo sigue funcionando como configuración normal de las herramientas que hay debajo. La única excepción es una tarea de copia de seguridad cuya clave usted elige que se libere en cada ejecución.

**Haga un fork y hágalo suyo.** StorageForge pretende ser un buen bloque de construcción, no un producto terminado que se toma o se deja tal cual. Haga un fork, recórtelo, modifíquelo o construya sobre él para adaptarlo a lo que necesite: la licencia Apache se lo permite, sin tener que pedir permiso a nadie. Los cambios que merezca la pena compartir son bienvenidos (consulte [Cómo colaborar](CONTRIBUTING.md)), pero no hay ninguna obligación.

## Para quién es

- **Homelabs que ya han crecido más allá de una sola máquina:** un NAS, un hipervisor, algunos contenedores, uno o dos VPS, y una configuración que vive en el historial de la shell y en la memoria de una sola persona.
- **Pequeñas empresas con una o dos personas que se ocupan de la informática,** que necesitan saber qué datos tienen una sola copia, quién puede llegar a qué y qué ha cambiado, sin una suite empresarial ni una suscripción en la nube.

## Su infraestructura sigue siendo suya

- **Autoalojado, sin cuenta que crear.** StorageForge se ejecuta como una pila de Docker Compose en una máquina suya, y no hay ningún servicio en la nube de StorageForge en el que registrarse. Su índice de los hosts se queda en su propia base de datos, en esa máquina, y no contacta con nada fuera de su red por iniciativa propia: la comprobación de nuevas versiones y todos los canales de alerta están desactivados hasta que usted los configure.
- **Herramientas normales, resultados normales.** Un recurso compartido que crea es un recurso NFS o Samba, una programación es un temporizador de systemd, una regla de cortafuegos es una regla de nftables, y una copia de seguridad es un repositorio de restic, Borg o Kopia. Si deja de usar StorageForge, no hay nada que migrar.
- **Código abierto bajo la [Apache License 2.0](LICENSE).** Léalo, audítelo, modifíquelo y ejecútelo. Todo lo que describe este README está en el código abierto.
- **Intercambio de claves poscuántico en los canales que controla,** X25519 híbrido con ML-KEM-1024, y firmas acompañadas de ML-DSA-87. Cuando un protocolo de terceros aún no tiene opción poscuántica, el inventario criptográfico lo muestra como excepción en lugar de ocultarlo. Consulte [Seguridad](docs/security.md).
- **La protección de datos es más fácil cuando los datos no salen.** Mantener el índice y los registros en sus instalaciones le ayuda a cumplir obligaciones como el RGPD, pero ninguna herramienta le hace cumplir por sí sola, y StorageForge no lo pretende.

## Qué es y qué no es

StorageForge no trae una pila de almacenamiento propia. Inicia sesión por SSH y maneja las herramientas que sus máquinas ya tienen: `rsync`, `zfs`, `btrfs`, LVM, mdadm, NFS, Samba, systemd, `nft` y demás. Un recurso compartido que crea es un recurso NFS o Samba normal y corriente, una programación es un temporizador de systemd normal, y una copia es un `rsync` o un envío de instantáneas normal. Lo que aporta es la automatización: sabe qué contiene cada host, comprueba un plan contra esa información antes de ejecutar nada y escribe el script por usted, de modo que no hace falta recordar los comandos ni su orden.

También asume lo que ya tiene, para que pueda editarse desde un único sitio:

- **Distribuciones de disco:** un host escaneado se abre en el planificador como un diseño construido a partir de lo que hay, incluidos sus discos, pools, subvolúmenes, LVM, mdadm y puntos de montaje.
- **Los recursos compartidos NFS y Samba** que encuentra el escaneo se pueden editar. Al aplicar, la línea antigua de `/etc/exports` o `smb.conf` se comenta tras hacer una copia de seguridad, y a partir de ese momento el recurso lo sirve el propio fichero de StorageForge.
- **Los trabajos de rsnapshot y snapper** se pueden importar. Conservan su propia configuración y sus temporizadores, y StorageForge puede ejecutarlos, pausarlos, restaurar desde ellos y cambiar su retención.
- **Los contenedores y las máquinas virtuales** se pueden capturar como compose, unidad Quadlet, XML de libvirt o YAML de Incus, y las lecturas posteriores se comparan con la captura.
- **Ajustes del motor Docker:** las claves que cambie se fusionan con el `daemon.json` existente del host, y se conserva el fichero antiguo.

Así pues, conlleva los mismos riesgos que ejecutar esos comandos usted mismo, y exige el mismo cuidado. Todo script muestra lo que haría antes de hacer nada, así que léalo antes de aplicar. Mantenga copias de seguridad y una forma de entrar en cada máquina que no sea SSH, como haría de todos modos. Ejecútelo en su LAN, detrás de su proxy TLS, y no en Internet.

Se publica bajo la [Apache License, versión 2.0](LICENSE), sin garantía alguna, y ninguno de sus autores es responsable de lo que haga en sus máquinas o con sus datos (secciones 7 y 8 de la licencia). Las versiones hasta la 0.6.11 inclusive se publicaron bajo la WTFPL, versión 2, y siguen disponibles bajo ella. Buena parte del código se escribió con ayuda de IA, y algunas funciones aún no han pasado por el laboratorio (consulte [Cómo se prueba](#cómo-se-prueba)).

## Por qué un plano de control

El almacenamiento y la red de unas cuantas máquinas suelen vivir en el historial de la shell, en una página antigua de una wiki y en la memoria de una sola persona. Desde ahí cuesta responder a las preguntas importantes: ¿qué datos tienen una sola copia?, ¿qué contenedores usan esta carpeta?, ¿cabrá esta copia?, ¿quién puede llegar a este recurso compartido?, ¿qué pasa si este disco falta cuando se ejecute el trabajo?

Las herramientas de monitorización muestran lo lleno que está un disco. Las de copia de seguridad copian lo que se les indica. Las de configuración aplican lo que se describe, pero no saben qué hay en el disco. StorageForge une todo eso: mantiene un registro consultable de lo que contiene cada host y comprueba cada plan contra ese registro antes de ejecutar nada.

StorageForge se desarrolla de forma activa y abierta. Es joven: lea [Estado actual](#estado-actual) antes de confiarle datos que no pueda perder.

## Funciones

**949 funciones están construidas**, y hay 35 más previstas. [Qué puede hacer StorageForge](docs/capabilities.md) las recoge todas en un único árbol. En resumen:

- **Ficheros:** un índice de cada host por SSH, en el que buscar por nombre, tamaño, antigüedad, host o carpeta desde la interfaz web o la CLI; qué cambió entre escaneos, carpetas duplicadas, datos fríos, tendencias de capacidad y registros de los hosts; inventario de Git, Docker y Podman; pasos sobre carpetas (crear, mover, enviar a la papelera, permisos, borrado seguro, archivos comprimidos).
- **Almacenamiento:** discos y particiones, formateo, estado SMART y borrado seguro; puntos de montaje y `/etc/fstab`; btrfs, ZFS, LVM, mdadm y LUKS, desde crear un pool hasta sustituir un disco; una calculadora RAID; un planificador que diseña un host completo y exporta ficheros Bash, Ansible, systemd y blueprint.
- **Recursos compartidos y almacenamiento remoto:** NFS, SMB, SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs y GlusterFS, servidor y clientes en un solo despliegue y limitados a sus clientes; cualquier remoto de rclone montado en un host, con rclone crypt.
- **Copias de seguridad y copias:** trabajos de copia, réplica, rotación, rsnapshot, archivo de Git y verificación; envíos de instantáneas btrfs y ZFS entre hosts; restic, Borg, Kopia y Proxmox Backup Server; copias de seguridad programadas de máquinas virtuales y pruebas de restauración; importación de trabajos de rsnapshot y snapper existentes; una cuadrícula de protección 3-2-1 y avisos de última copia; copias de seguridad nocturnas del propio StorageForge.
- **Instantáneas:** instantáneas de btrfs, ZFS, LVM y máquinas virtuales, pilas de contenedores en reposo, bloqueos, políticas de retención y una vista previa antes de revertir.
- **Cargas de trabajo:** cada contenedor y cada máquina virtual en una sola página, en Docker, Podman, LXC, Incus, libvirt y Proxmox VE; crear, cambiar, arrancar, detener, hacer instantáneas, adoptar y eliminar, siempre como un plan comprobado; máquinas virtuales a partir de imágenes cloud, ISO o discos físicos; instalación de los entornos de ejecución por usted; exportaciones a Terraform, OpenTofu, Puppet y Ansible.
- **Hosts y reconstrucciones:** configuraciones de host guardadas, con diferencias y scripts de reinstalación; clonación y migración entre máquinas físicas y virtuales; un segundo sistema junto al primero; actualizaciones del sistema en hosts con apt, dnf, zypper y pacman; recuperación ante desastres del propio controlador.
- **Red:** puentes, VLAN, agregados (bonds), rutas y direcciones; reglas de cortafuegos para nftables, iptables, firewalld y ufw con temporizador de reversión; redes privadas (la red WireGuard propia de StorageForge, WireGuard, Tailscale, Headscale, NetBird, ZeroTier, Nebula, OpenZiti, Netmaker, OpenVPN, strongSwan); túneles (Cloudflare Tunnel, Pangolin, frp, ngrok); dispositivos de red (RouterOS, OpenWrt, OPNsense, Cisco IOS) mediante un único lenguaje con reversión en el dispositivo; un mapa de la infraestructura que responde quién llega a un puerto, qué está expuesto y qué ha cambiado.
- **Seguridad:** un centro de seguridad con una base de bastionado, comprobaciones de integridad y detección y paquetes de evidencias; pasos de bastionado para el kernel, SSH, SELinux y AppArmor; una autoridad de certificación SSH; roles, llaves FIDO2 y reautenticación; un registro de auditoría encadenado por hash; un enclave de claves opcional en una máquina virtual; análisis de imágenes con Trivy, Grype y OpenSCAP; una consola web auditada.
- **Defensa contra ransomware:** ficheros señuelo, un freno en el lado del host, bloqueos de retención, pasos de cuarentena y aislamiento (airgap), vistas de radio de impacto y de sala limpia, playbooks y una línea de tiempo. Consulte [Defensa contra ransomware](docs/ransomware-defense.md).
- **Secretos y claves:** una bóveda cifrada de claves SSH (Argon2id, AES-256-GCM), un almacén de secretos que los entrega a los hosts por la entrada estándar, claves de host fijadas y tokens de API cuya caducidad se comprueba.
- **Monitorización y alertas:** un centro de notificaciones alimentado por trabajos, deriva, escaneos, puntos de montaje, discos, pools, copias de seguridad, certificados y dispositivos; canales para ntfy, Gotify, webhooks, PagerDuty y SMS; reglas y anomalías en los registros; SMART, CPU, memoria, E/S, scrubs y reconstrucciones RAID.
- **Planes de cambio y despliegues:** pasos preparados y comprobados que se convierten en Bash o Ansible; un ejecutor firmado en cada host; un planificador con ventanas, jitter y límites de concurrencia; detección de deriva en todo lo desplegado; nodos remotos tras NAT mediante un túnel.
- **Edge (en la rama `proxy`):** publicar servicios locales a través de una salida que usted elige entre sus propios hosts, o un invitado detrás de la única dirección pública de un host Proxmox VE: nginx con ModSecurity y el OWASP CRS, reglas de acceso que deniegan por defecto, inicios de sesión con Authelia, certificados por ACME (HTTP-01 o DNS-01), sus dominios y registros DNS con las salidas como servidores de nombres, CrowdSec, teléfonos y portátiles en un túnel WireGuard siempre activo, un mapa de visitantes y alertas; se configura con un asistente de seis pasos como un solo plan, o de forma independiente y adoptado después. Sin probar aún en el laboratorio. Consulte [SF Edge](docs/edge.md).
- **Toolbox:** un catálogo firmado de herramientas que instalar y quitar en los hosts, como WireGuard, Caddy, Prometheus, Grafana, Uptime Kuma y Wazuh, cada una con su exposición y su riesgo a la vista antes de nada. Consulte [Toolbox](docs/toolbox.md).
- **Integraciones:** Proxmox VE, Proxmox Backup Server, TrueNAS, Xen Orchestra, Portainer, Dockhand, Komodo y Pangolin a través de sus API; exportaciones a NetBox, Grafana, canvas de Obsidian e informes en Markdown.
- **Agente (opcional):** un pequeño agente en Rust que se conecta él mismo al controlador para vigilar cambios en ficheros y ejecutar plugins firmados, y que nunca escucha. Consulte [Agente](docs/agent.md).
- **Interfaces:** una interfaz web con paleta de comandos, atajos de teclado y enlaces directos, y contraste WCAG AA en sus temas claro y oscuro (consulte [Accesibilidad](ACCESSIBILITY.md)); una CLI completa; una API con los mismos permisos que la interfaz.

## Cómo funciona, paso a paso

1. **Escanear.** Una clave vinculada de la bóveda se conecta por SSH y ejecuta comandos normales de solo lectura: `find`, `findmnt`, `lsblk`, `df`, `ip`, `ss`, `journalctl`, `zpool`, `git`, `docker` y las consultas del gestor de paquetes. También lee ficheros como `/etc/fstab`, la configuración de Samba y el `authorized_keys` de cada cuenta. Un escaneo no instala nada, y lo único que deja es una carpeta temporal de corta vida en `/tmp`, que él mismo elimina.
2. **Consultar.** La topología, la búsqueda y los paneles de inventario responden desde el índice, sin conectarse a ningún host.
3. **Diseñar.** Marque niveles, protección, exportaciones y enlaces. Su intención sobrevive a los nuevos escaneos.
4. **Planificar.** Prepare cambios, traslados, recursos compartidos o una tarea. Cada uno se comprueba contra el índice mientras lo edita.
5. **Actuar.** Descargue el script y ejecútelo usted mismo, o despliéguelo mediante el runner del host, que solo ejecuta scripts firmados por StorageForge. Sin opciones, un script solo informa `ok`, `missing` o `conflict`. Solo cambia algo cuando se le pasa su opción de modo (`--apply`, o `--run`, `--install` o `--cutover` para traslados y tareas).
6. **Volver a escanear.** El siguiente escaneo muestra el resultado y señala la deriva si algo desplegado se ha cambiado a mano.

Las reglas que sigue cada función están en [Conceptos](docs/es/concepts.md#las-reglas).

## Qué deja en sus hosts

Todo lo que StorageForge instala en un host funciona sin él. Los scripts y unidades generados llevan sus propias funciones auxiliares y no llaman a nada del controlador que necesiten para ejecutarse.

- **Las programaciones, las tareas de almacenamiento y los trabajos** (copias, réplicas, rsnapshot, réplicas de git, envíos de instantáneas, sus comprobaciones y rotaciones) se ejecutan desde temporizadores de systemd en el host, o desde cron donde no hay systemd. El controlador nunca los inicia. Una ejecución informa al controlador si puede; si no puede, el script lo indica, guarda el registro en el host para el siguiente escaneo y continúa.
- **Los recursos compartidos, puntos de montaje, reglas de cortafuegos, redes privadas, túneles y el vigilante de señuelos contra ransomware** son servicios y configuración normales, y vuelven solos tras un reinicio.
- **Los scripts instalados se pueden leer y ejecutar a mano.** Sin opciones solo informan, así que puede ver qué haría uno sin que haya nada más en marcha.

Algunas cosas sí necesitan el controlador, o algo que usted guarde por su cuenta:

- Los nuevos despliegues y cambios, los escaneos, las alertas y las vistas web.
- **Las claves de LUKS y de rclone crypt viven en la bóveda del controlador.** Guarde una copia fuera de línea de cada una: sin ella, si el controlador ha desaparecido, un host no puede volver a abrir un pool cifrado tras un reinicio.
- Los certificados de host de la CA SSH (90 días) y los certificados de Nebula (dos años por defecto) se renuevan desde el controlador.
- En una red privada en la que el propio controlador es el concentrador (hub), los hosts dejan de alcanzarse entre sí a través de él cuando desaparece.
- Los bloqueos de retención se liberan a través del controlador. Sin él, root tiene que liberarlos a mano en el host.

Retirar el acceso de despliegue (`storageforge-index deploy setup-script --remove`, ejecutado como root) elimina la cuenta, el runner y la regla sudo de StorageForge y deja en su sitio los datos, los recursos compartidos y los temporizadores. Un trabajo o un envío de instantáneas que inicia sesión en ese host desde otro usa esa cuenta, así que muévalos o elimínelos antes. Cada tipo de elemento que instala StorageForge (programaciones, tareas, trabajos, el vigilante de señuelos, el agente, el acceso de escaneo) tiene su propia desinstalación.

## Qué puede abrir en un host y qué no

StorageForge nunca abre un puerto ni relaja un cortafuegos por su cuenta. Cada apertura procede de algo que una persona ha diseñado y aplicado, y el plan dice qué va a abrir antes de ejecutarse. Los únicos cambios de cortafuegos que hace sin que nadie los aplique son bloqueos: el freno contra ransomware, una vez que usted lo ha armado.

- **El escaneo** no abre ningún puerto, no cambia ninguna regla de cortafuegos y no añade nada. Solo ve lo que puede leer la cuenta de escaneo.
- **El acceso de escaneo de solo lectura** (opcional, se configura una vez como root) no añade ninguna regla sudoers. Añade un grupo, copias de `find` y `sha256sum` que pueden leer cualquier fichero y no escribir nada, una clave con la que el host firma sus resultados de escaneo y un trabajo horario de root que recoge el estado SMART y de btrfs.
- **El acceso de despliegue** (opcional) no abre ningún puerto y no toca el cortafuegos ni `sshd_config`. Añade una cuenta de sistema sin contraseña, cuya clave SSH solo puede iniciar el runner, y un fichero sudoers que permite a esa cuenta ejecutar dos cosas como root: el runner y el conjunto fijo de acciones que usan los trabajos para servirse entre sí. El runner comprueba en el host que cada script lo haya firmado este controlador, para este host, en los últimos diez minutos, y que nunca se haya ejecutado antes. Una clave de despliegue robada, por sí sola, no ejecuta nada.
- **La contraseña de sudo** que escribe para configurar el acceso va a esa única sesión SSH y nunca se almacena, se registra ni se audita. Solo se envía a un host cuya clave haya comparado y confirmado una persona. Si lo prefiere, puede ejecutar usted mismo el script de configuración como root.
- **Cosas que abren puertos al aplicarlas:** recursos compartidos, herramientas del Toolbox, redes privadas y túneles. Aplicar un recurso compartido también abre su puerto en el cortafuegos del host: con ufw, solo para los clientes que indique; con firewalld, o si no indica direcciones, para cualquier origen. S3, WebDAV y rclone serve escuchan en todas las interfaces, igual que las herramientas del Toolbox cuya función es servir a la red (WireGuard, OpenVPN, Samba, NFS, Caddy, Traefik y algunas más). La mayoría de las demás herramientas escuchan en loopback. Un túnel puede publicar un servicio sin abrir ningún puerto, de modo que una lectura del cortafuegos no lo mostrará.
- **Las reglas de cortafuegos y de SSH** solo cambian mediante un paso de un plan. Una regla de permiso sin origen significa «desde cualquier sitio». En routers y otros dispositivos de red, cada cambio instala antes un temporizador de reversión en el propio dispositivo, que deshace el cambio si no se confirma, aunque StorageForge haya desaparecido. En los hosts Linux ese temporizador es opcional.
- **El agente** está desactivado en todos los hosts hasta que alguien lo activa. Nunca escucha: es él quien se conecta al controlador y añade una regla de cortafuegos que lo limita a alcanzar el controlador. Por esa conexión, el controlador solo puede enviar plugins que usted haya aprobado, nunca comandos.
- **El controlador** publica un único puerto, el 8443, solo HTTPS, en todas las interfaces salvo que se defina `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Sin iniciar sesión, solo se puede llegar al portal de inicio de sesión, a una comprobación de estado y a los endpoints de informes, cada uno de los cuales necesita su propio token. Los nodos remotos (puerto 2222), el receptor del agente (7843) y netconsole son complementos aparte, desactivados salvo que los inicie.

Lo único que conviene tener presente: una vez que un host tiene acceso de despliegue, quien controle StorageForge y tenga el permiso `hosts.command` puede ejecutar allí sus propios comandos como root. No es más que el acceso SSH de root que usted le concedió, pero hace que merezca la pena proteger el controlador. El resto de la protección:

- **Las claves SSH se cifran en reposo.** Una clave derivada del secreto de la bóveda con Argon2id envuelve una clave AES-256-GCM distinta para cada clave SSH. Una clave solo se descifra en memoria bloqueada cuando una tarea la necesita, se entrega a un ssh-agent que vive únicamente durante esa tarea y se borra después. Con el [enclave de claves](docs/secrets.md) opcional, una pequeña máquina virtual sin red ni disco, la clave de la bóveda y las claves SSH permanecen dentro de la VM y las firmas se generan allí. Las claves RSA y las claves que importe pasan por el controlador una vez, al entrar.
- **Las copias de seguridad nunca contienen el secreto de la bóveda.** Guárdelo en otro sitio. Active el [segundo cerrojo](docs/security.md) y el secreto, por sí solo, no abre nada.
- **Los secretos de los planes** (claves de autenticación, contraseñas, tokens) permanecen en la bóveda hasta que se aplica un plan. Llegan al host por la entrada estándar de la ejecución firmada y acaban en memoria bajo `/run/storageforge/secrets`. Nunca aparecen en un plan, un script, una exportación, la salida de una ejecución ni el registro de auditoría.
- **Cada acción comprueba un permiso.** Los roles son conjuntos de permisos, y hay cuatro predefinidos. Ejecutar comandos en hosts y otras acciones sensibles vuelven a pedir la contraseña al cabo de cinco minutos. Una llave FIDO2 permite iniciar sesión y confirmar acciones de emergencia. Las sesiones duran 30 minutos por defecto, y los inicios de sesión fallidos tienen limitación de frecuencia. Los roles se aplican a la interfaz web y a la API. La CLI del servidor tiene acceso total.
- **Claves de host:** StorageForge mantiene su propio `known_hosts` e ignora `~/.ssh/config`. Guarda la clave de un host la primera vez que lo escanea, y a partir de ahí una clave cambiada provoca un fallo. Antes de enviar una contraseña o abrir la consola, una persona tiene que confirmar la huella.
- **El registro de auditoría es de solo anexado y está encadenado con hashes,** y `storageforge-index audit verify` lo comprueba. Sin el enclave, no se detectan las entradas recortadas del final del registro. Con él, sí.

[Seguridad](docs/security.md) ofrece la imagen completa.

## Cómo se prueba

- **Batería unitaria:** unas 4.710 pruebas en tres bloques. *Light* es Python puro y la API. *Medium* ejecuta los scripts Bash generados contra herramientas simuladas, el planificador de tareas, nft e iptables en modo de comprobación, y el enclave y el agente reales en Rust. *Heavy* usa Chromium mediante Playwright, un sshd real, Docker, el cortafuegos del kernel y WireGuard. Las pruebas de propiedades se ejecutan en cada pasada light y, de nuevo, con 2.000 ejemplos y una semilla nueva en una pasada *deep*.
- **Ambas bases de datos, en cada versión:** desde la 0.6.4, cada versión ejecuta light, medium y heavy sobre SQLite y sobre PostgreSQL 16. Cada pasada en PostgreSQL aplica todas las migraciones a una base de datos nueva. No se ha probado la actualización de una base de datos PostgreSQL 0.5.x existente.
- **La CI** (GitHub y Forgejo) ejecuta todos los bloques sobre ambas bases de datos, ruff y shellcheck, zizmor sobre los flujos de trabajo, una comprobación de que el planificador del navegador y `capacity.py` coinciden, las pruebas en Rust de los crates del agente y del protocolo (wire), y una compilación doble de la imagen del enclave de claves para comprobar que es reproducible. El trabajo de análisis de imágenes (Trivy y Grype) está en rojo por problemas conocidos en el kernel del enclave y en la imagen base, pendientes de una decisión.
- **Cada función está asociada a sus pruebas:** `tests/feature_map.py` enumera cada función con sus pruebas unitarias y sus comprobaciones de laboratorio, y una prueba falla si una función, ruta o comando no tiene ninguna.
- **El [laboratorio KVM](docs/kvm-lab.md)** escanea, despliega, hace envíos entre hosts y rompe cosas en máquinas virtuales desechables con Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux y Alpine, con btrfs, ZFS, LVM, mdadm, LUKS y XFS, además de Proxmox VE, TrueNAS, XCP-ng, RouterOS, OpenWrt y OPNsense. Funciona sobre todo a través de la API, y una comprobación carga todas las páginas de la interfaz web. La última pasada completa, el 2026-11-17 para la 0.5.3, superó 589 comprobaciones, no falló ninguna y omitió 2.
- **Aún sin probar en el laboratorio:** ninguna versión 0.6.x ha pasado por el laboratorio. La mayor parte de lo que añadió la 0.6.0 solo está construido y con pruebas unitarias, incluidas la página Workloads, las conexiones con plataformas, el Toolbox, el agente, la CA SSH, los pasos de red privada y buena parte del trabajo de seguridad, red y migración. El [registro de cambios](CHANGELOG.md) indica qué. Alpine se puede escanear, pero los despliegues se rechazan porque no tiene bash ni systemd.
- **Lo que ninguna prueba comprueba todavía:** una prueba comprueba que los scripts llevan completo el kit compartido, y las pruebas de trabajos, envíos y del planificador de tareas ejecutan los programas reales del host sin controlador. Ninguna prueba corta todavía el controlador a mitad de una ejecución ni comprueba que cada script generado sea autosuficiente.

## Instalación

**Necesita** una máquina Linux con Docker y Compose v2 que pueda llegar a sus hosts por SSH, y hosts con un servidor SSH. No hay que instalar nada en un host para escanearlo. [Instalación y configuración](docs/es/install.md) es la guía completa: ajustes, certificados, primer administrador, acceso de solo lectura y de despliegue, los componentes opcionales, la actualización y la desinstalación.

**En una línea.** En la máquina que vaya a ejecutar StorageForge:

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

Clona el repositorio, cambia a la última versión publicada, construye y arranca la pila, espera a que esté sana y muestra los pasos siguientes. Nunca instala Docker por usted. En un terminal pregunta primero la ubicación, la rama, la base de datos, la red, un nombre visible y un logotipo, el nombre con el que se inicia sesión y el primer administrador, las actualizaciones automáticas y qué funciones activar, y luego muestra el comando que instala igual sin preguntas. Añada `-s -- --branch mcp` (o `proxy`, `mcp-proxy`, `main`) después de `sh` para ejecutar una rama, `--postgres` para PostgreSQL, `--localhost` para que la interfaz web quede en esta máquina, `--auth-domain NOMBRE` para el nombre con el que los navegadores la abren (como `sf.home.lan`; por defecto, el nombre completo de esta máquina), `--auto-update` para instalar desde entonces cada nueva versión firmada de esa rama, y `--help` para lo demás. Vuelva a ejecutarlo para actualizar. Para leerlo antes: `curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh -o install.sh && less install.sh && sh install.sh`.

**O a mano, paso a paso:**

**1. Arránquelo.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env   # el nombre con el que los navegadores la abren (main y posteriores)
docker compose up -d --build
```

`v0.6.11` es la última versión publicada. Si quiere lo añadido desde entonces, use `main`; para esas funciones, `mcp`, `proxy` o `mcp-proxy` (consulte [Estado actual](#estado-actual)).

**2. Guarde el secreto de la bóveda en otro sitio.** Sin él no se pueden leer las claves SSH de la bóveda, y las copias de seguridad nunca lo contienen.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Cree el primer administrador con un enlace de invitación e inicie sesión.**

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

Muestra un enlace de un solo uso, `https://storageforge.lan:8443/invite/…` (el nombre de `STORAGEFORGE_AUTH_DOMAIN`), y su código QR para un teléfono. El instalador crea este enlace por usted cuando nombra al administrador sin darle contraseña, y si no, muestra esta orden en sus últimos pasos; si el enlace se pierde o caduca, `setup invite admin --renew --qr` da uno nuevo. Abra el enlace: la página le hace instalar la autoridad web propia de este servidor, que firma su certificado (compare antes su huella con `docker compose exec storageforge storageforge-index tls state`), elegir una contraseña, y luego iniciar sesión en el portal y añadir un segundo factor. El código de un solo uso que el portal pide para confirmar que es usted aparece en la página de invitación. Después se abre la página **Setup**: invite a más personas en bloque y conecte sus servidores en bloque. (`authelia user add` crea en cambio una cuenta con contraseña; su código está en `/account/code`.)

**4. Escanee un host.** En el host, cree una cuenta `scan` sin contraseña. Después genere una clave en la bóveda y ponga su mitad pública en `~scan/.ssh/authorized_keys` en ese host, o use **Keys → Install on a host**. A continuación:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

**5. Si lo desea,** conceda al host acceso de escaneo de solo lectura (**Access**) para que los escaneos vean todos los ficheros. **Cuando quiera que cambie cosas,** configure el acceso de despliegue (**Deploy → Set up…**). Cada uno pide una contraseña de sudo una sola vez, solo para esa sesión.

Para probarlo sin tocar un host real, `examples/demo/demo.sh` ejecuta todo el flujo contra un destino SSH desechable. Sin Docker, consulte [Instalación y configuración → Sin Docker](docs/es/install.md#5-sin-docker).

## Estado actual

- **`main` es mayoritariamente estable** (el propietario, 2026-12-12). Es la base: el almacenamiento y lo básico. Las correcciones llegan ahí primero, y es lo que debe ejecutar si sigue una rama en lugar de una versión publicada. «Mayoritariamente» significa que lo que el [registro de cambios](CHANGELOG.md) marca como *built, not lab-tested* aún no se ha probado con una máquina real en el laboratorio (consulte [Cómo se prueba](#cómo-se-prueba)).
- La versión 0.6.11 (2026-11-27) es la última publicada; `main` tiene más desde entonces, listado en *Unreleased* en el [registro de cambios](CHANGELOG.md). Cada rama tiene sus propias etiquetas de versión firmadas: `vX.Y.Z` en `main`, y `vX.Y.Z-mcp`, `vX.Y.Z-proxy` y `vX.Y.Z-mcp-proxy` en las demás, todas de la misma versión, de modo que una instalación de cualquier rama puede actualizarse sola ([Updates](docs/operations.md#updates)).
- Se mantienen cuatro ramas, en GitHub y en el Forgejo del proyecto:

  Las cuatro ramas se describen [al principio de esta página](#storageforge).

  `main` se fusiona en las otras tres a medida que avanza, y `mcp-proxy` recibe `mcp` y `proxy` a medida que avanzan. Una función pasa a `main` solo cuando lo decide el propietario.
- Está pensado para una LAN, detrás de su proxy TLS. No lo publique en Internet. El único puerto que puede quedar expuesto es el del [túnel para nodos remotos](docs/remote-nodes.md), que es opcional.
- Desde la 0.6.2 se sigue la [hoja de ruta de la 0.7.0](roadmap-0.7.0.md): se está consolidando el backend para que cada trabajo se haga en un único sitio, con correcciones por el camino. Lo que aún no se ha probado con un dispositivo o servicio real figura en el [registro de cambios](CHANGELOG.md), en [roadmap.md](roadmap.md) y en [progress.md](progress.md).

## Cómo orientarse

| Dónde | Qué |
| :--- | :--- |
| [docs/](docs/es/README.md) | Toda la documentación, empezando por [instalación y configuración](docs/es/install.md), [primeros pasos](docs/es/getting-started.md), [conceptos](docs/es/concepts.md) y [qué puede hacer StorageForge](docs/capabilities.md) |
| [storageforge-indexer/](storageforge-indexer/README.md) | El código |
| [CHANGELOG.md](CHANGELOG.md) | Qué ha cambiado |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Cómo colaborar |
| `notebook/` | Hallazgos de auditoría y la hoja de ruta, como bóveda de Obsidian |
