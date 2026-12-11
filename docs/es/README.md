[English](../README.md) | [Deutsch](../de/README.md) | [Français](../fr/README.md) | **Español** | [Italiano](../it/README.md)

> **Nota:** este documento es una traducción del original en inglés, [docs/README.md](../README.md), en el commit `8fee5da7`. Si hay discrepancias, prevalece la versión inglesa. Salvo las páginas de esta carpeta ([instalación](install.md), [primeros pasos](getting-started.md), [conceptos](concepts.md) y el [glosario](GLOSSARY.md)), las páginas enlazadas están en inglés.

# Documentación de StorageForge

StorageForge inventaría, planifica y modifica el almacenamiento de una flota de máquinas Linux desde un único sitio. Indexa cada host por SSH sin agente, muestra lo que encuentra como una topología y un grafo editables, comprueba cada plan contra ese índice y convierte los planes en scripts que informan de lo que harían antes de cambiar nada. Puede ejecutar esos scripts usted mismo o desplegarlos mediante un runner firmado en cada host.

![Vista de topología](../images/topology.jpg)

> **Sin promesas.** Probablemente funcione, pero ejecuta comandos de root en sus máquinas y dispositivos, no tiene garantía de ningún tipo y nadie que lo haya escrito se hace responsable si rompe algo. Mantenga copias de seguridad probadas y una forma de entrar que no dependa de él, y pruébelo primero en algo desechable. La versión completa está al principio del [README del proyecto](../../README.es.md).

El código está en [`storageforge-indexer/`](../../storageforge-indexer). Su [README](../../storageforge-indexer/README.md) es la versión corta; estas páginas son la completa.

## Por dónde empezar

| Página | Qué cubre |
| :--- | :--- |
| [Instalación y configuración](install.md) | La guía completa: qué se necesita, ajustes, certificados, el primer administrador, un primer host con acceso de solo lectura y de despliegue, libvirt, la consola, Tailscale, alertas, copias de seguridad, nodos remotos, uso sin Docker, actualización y desinstalación |
| [Primeros pasos](getting-started.md) | Instalar con Docker o pip, crear una cuenta, añadir una clave, escanear el primer host, ejecutar la demo |
| [Conceptos](concepts.md) | Cómo encajan las piezas y las reglas que sigue cada función |

## Todas las funciones

La [guía de funciones](../features/README.md) cataloga todas las funciones, con su funcionamiento y capturas del laboratorio KVM. [Qué puede hacer StorageForge](../capabilities.md) cubre lo mismo en forma de árbol, a partir del código, donde cada hoja es algo que puede hacer; consúltelo cuando quiera saber si algo existe.

## Uso

| Página | Qué cubre |
| :--- | :--- |
| [Interfaz web](../web-ui.md) | Las vistas, los paneles laterales, los menús contextuales y las demás páginas enlazadas desde la cabecera, incluida [Workloads](../workloads-page.md) |
| [Planificador](../planner.md) | La herramienta de diseño en `/planner`: dispositivos, puntos de montaje, enlaces, RAID, protección, exportación |
| [Escaneo y búsqueda](../scanning-and-search.md) | Qué lee un escaneo, salvaguardas, sincronización incremental, acceso de solo lectura, descubrimiento de git y Docker, patrones de búsqueda |
| [Planes y scripts](../plans-and-scripts.md) | Cambios preparados, traslados de datos, recursos compartidos NFS/SMB y tareas de almacenamiento construidas con bloques, y los scripts que generan |
| [Trabajos de copia de seguridad](../backup-jobs.md) | Instantáneas de una carpeta en un repositorio restic, Borg o Kopia (una carpeta del host, otro host de StorageForge o un servicio de almacenamiento con credenciales de la bóveda), con retención por borrado, la clave del repositorio guardada en el host o entregada en cada ejecución, instantáneas, navegación y restauración, copias configuradas a mano detectadas, importadas y asumidas, y pruebas de restauración. Construido, sin probar en el laboratorio |
| [La página Workloads](../workloads-page.md) | Todos los contenedores y máquinas virtuales como un único árbol, cómo leerlo, las acciones y el asistente de creación como planes, y los pasos de Proxmox VE. Construido, sin probar en el laboratorio |
| [Plantillas cloud-init](../cloud-init-templates.md) | Lo que recibe una VM nueva en el primer arranque además de su cuenta de acceso (usuarios, paquetes, ficheros, comandos, la red), creado una vez y nombrado en un paso de VM en libvirt, Proxmox VE, Incus, la instalación del sistema operativo, Xen Orchestra o TrueNAS: los campos, las versiones y la fijación, lo que admite cada sistema, los secretos de la bóveda y las comprobaciones. Construido, sin probar en el laboratorio |
| [Planes de cambios](../change-plans.md) | Cómo pasa un plan de guardado a aplicado (comprobación, informe, aplicación desde el informe, 409 si el plan ha cambiado) y el paso de instalación de entornos de ejecución |
| [Conexiones con plataformas](../api-connections.md) | Proxmox VE, Backup Server y Datacenter Manager leídos a través de sus API: lo mínimo que necesita cada token, la relectura, el certificado fijado y lo que podría hacer con un token una aplicación web comprometida |
| [Secretos para pasos de planes](../secrets.md) | El almacén de secretos: secretos creados, mostrados una vez, llevados a un paso por la stdin del runner, rotados y eliminados, y lo que la aplicación web puede obtener de él |
| [Despliegues](../deployments.md) | Acceso de despliegue, el runner firmado, trabajos desplegados, alertas y deriva |
| [Nodos remotos](../remote-nodes.md) | Hosts detrás de NAT que se conectan a través de un túnel restringido |
| [El agente](../agent.md) | El agente opcional, que se activa host por host: sus dos programas, cuentas y una única línea de sudoers, entornos de ejecución, plugins y manifiesto firmados, y lo que puede y no puede hacer. Construido, sin probar en el laboratorio |
| [Sistemas de ficheros en red y almacenamiento remoto](../network-filesystems.md) | Montar un remoto de rclone (con rclone crypt encima), los protocolos del asistente de recursos compartidos más allá de NFS y SMB (SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs, GlusterFS) y dónde vive cada secreto. Construido, sin probar en el laboratorio |
| [Proxmox, TrueNAS y XCP-ng](../appliances.md) | Cómo conectarse a estas plataformas y qué puede hacer StorageForge en cada una |

## Operación

| Página | Qué cubre |
| :--- | :--- |
| [Seguridad](../security.md) | Bóveda de claves, el enclave de claves y su kernel con el VEX correspondiente, registro de auditoría, cuentas y sesiones, identidad de los hosts, bastionado de contenedores |
| [Defensa contra ransomware](../ransomware-defense.md) | El panel Security: señuelos, bloqueos de retención, el freno en el lado del host, cuarentena, procedimientos (playbooks), evidencias y lo que se ha probado y lo que no |
| [Operaciones](../operations.md) | Configuración, copias de seguridad, certificados, retención, registros, actualizaciones, actualizaciones de dependencias |
| [Recuperación ante desastres](../disaster-recovery.md) | Qué guardar en otro sitio y cómo reconstruir en una máquina nueva |
| [Consola](../console.md) | Un terminal en un host o una VM desde el navegador: SSH por LAN o Tailscale, o la consola serie de una VM, con cada sesión auditada y, opcionalmente, grabada por completo |
| [Máquinas virtuales en libvirt](../vms.md) | El panel de VM, instantáneas solo de disco con los sistemas de ficheros congelados por el agente invitado, revertir y eliminar, instantáneas y copias de seguridad programadas de VM, modificar una VM, redes y pools de libvirt, y copiar una VM tal cual a otro host libvirt |
| [Toolbox](../toolbox.md) | Herramientas de un catálogo firmado (WireGuard con su gestor de pares, Cockpit, Uptime Kuma), instaladas en hosts como planes de cambios, con el método más seguro primero, etiquetas de riesgo, anulaciones, una desinstalación que conserva los datos, adaptadores que leen el estado de cada herramienta, entradas personalizadas firmadas en su propia máquina, y lo que la firma del catálogo protege y lo que no. Construido, sin probar en el laboratorio |
| [Cargas de trabajo](../workloads.md) | Stacks de compose, contenedores LXC e instancias de Incus con sus etiquetas y reglas de cortafuegos, actualizaciones de imágenes con reversión, VM desde ISO, consejos de ubicación, MAC al desplegar, Quadlets, adopción de una carga de trabajo con deriva, stacks en reposo (quiesced), cargas gestionadas externamente y exportaciones a Terraform, OpenTofu y Puppet. Construido, sin probar en el laboratorio |
| [Clonación y migración de hosts](../host-migration.md) | Copiar un servidor o un equipo de escritorio entre máquinas físicas y virtuales en cualquier dirección, para pruebas o migraciones. En diseño; la lista de paquetes está construida |
| [Hosts de destino](../target-hosts.md) | Qué necesita una máquina escaneada o modificada, y SSH para enviar instantáneas |
| [Dispositivos de red](../network-devices.md) | Routers, switches y cortafuegos, el lenguaje de red único, cambios con reversión en el dispositivo, el escáner opcional, el planificador de gestión |
| [Cortafuegos estandarizado (DSL al estilo MikroTik)](../standardized-firewall-mikrotik.md) | Una especificación de un único lenguaje de cortafuegos para todos los hosts, compilado para cada backend |
| [Pila de red estandarizada (DSL al estilo MikroTik)](../standardized-network-stack-mikrotik.md) | Una especificación de un único lenguaje para toda la pila de red, compilado para cada backend |
| [Mapa de infraestructura](../infrastructure-map.md) | Redes, cortafuegos, servicios a la escucha, contenedores y máquinas virtuales de todos los hosts, quién puede llegar a qué, y planificación a partir de ello |
| [Laboratorio KVM](../kvm-lab.md) | Las máquinas virtuales de prueba desechables, los niveles de prueba y las distribuciones que cubren |
| [Resolución de problemas](../troubleshooting.md) | Mensajes habituales, qué los provoca y qué hacer |
| [Referencia de la CLI](../cli-reference.md) | Todos los comandos de `storageforge-index` |
| [Referencia de la API](../api-reference.md) | Todas las rutas HTTP |
| [Base de datos](../database.md) | Esquema, migraciones, cómo usan las consultas los índices |

## Registros

| Página | Qué cubre |
| :--- | :--- |
| [Estudio de consolidación del backend, 2026-11-26](../audit-2026-11-26-backend.md) | 107 sitios en los que distintas funciones llevan su propia copia del mismo trabajo, cada uno revisado por un segundo lector, y los que se dejan separados a propósito |
| [Auditoría de la interfaz, 2026-11-04](../audit-2026-11-04-ui.md) | Cómo están organizadas las pantallas y cómo se comportan, el planificador frente a lo que la plataforma ha aprendido desde que se escribió, y 41 hallazgos con evidencias |
| [Caza de errores, 2026-11-25](../bug-hunt-2026-11-25.md) | Los hallazgos de la auditoría de todo el código que seguían abiertos cuando se publicó la 0.6.0, cada uno etiquetado como confirmado, plausible o sin verificar |
| [Informes de errores, 2026-11-10](../bug-reports-2026-11-10.md) | Seis informes de errores y defectos de la interfaz, corregidos en la 0.5.1 |
| [Validación en laboratorio, 2026-11-01](../lab-validation-2026-11-01.md) | Orquestación del almacenamiento en el laboratorio KVM, centrada en casos límite y recuperación |
| [Auditoría de pruebas, 2026-11-03](../test-audit-2026-11-03.md) | Qué cubrían las baterías de pruebas, el nivel de laboratorio y el mapa de funciones añadidos, y los errores que encontraron |
| [Informe de pruebas, 2026-11-16](../test-report-2026-11-16.md) | Los bloques de pruebas, las pruebas aleatorias, la cobertura, las pruebas de estrés en SQLite y PostgreSQL, los errores que encontraron y el fallo grave |
| [Auditoría de la defensa contra ransomware, 2026-11-02](../audit-2026-11-02-ransomware-defense.md) | La primera implementación de la hoja de ruta, qué fallaba en ella y qué se encontró al sustituirla |
| [Auditoría de funciones, 2026-11-01](../audit-2026-11-01-features.md) | El código comparado con la documentación y puesto a prueba en el laboratorio, y en qué discrepaban |
| [Auditoría del código, 2026-11-01](../audit-2026-11-01-code.md) | Errores encontrados leyendo el código, y lo que se revisó y estaba bien |
| [Auditoría de coherencia, 2026-10-29](../audit-2026-10-29.md) | Sitios en los que el código, el README y las reglas de [Conceptos](concepts.md) no coinciden, encontrados mientras se escribían estas páginas |
| [Diseño de los despliegues](../../deployments-design.md) | El diseño original de los despliegues (2026-10-27) |
| [Panorama competitivo](../competitive-landscape.md) | Herramientas similares en el sector, el linaje de diseño (inventario de la flota, plan antes del cambio, SSH sin agente) y matriz de funciones |
| [Auditoría de seguridad, 2026-10-28](../../security-audit-2026-10-28.md) | Hallazgos y correcciones |
| [Parámetros de seguridad](../../security-parm.md) | El modelo de amenazas y la lista de comprobación de bastionado, del 2026-10-26 |
| [Hoja de ruta](../../notebook/Roadmap.md) | El orden en que se trabajaron los hallazgos, hasta el 2026-11-01. El plan de versiones es la hoja de ruta de más abajo |
| [Hoja de ruta: 0.7.0](../../roadmap-0.7.0.md) | Lo que viene: las funciones que hacen el mismo trabajo comparten un único backend, en las versiones 0.6.2 a 0.7.0 |
| [Hoja de ruta](../../roadmap.md) | Todo lo que sigue abierto, bajo 0.6.0. La hoja de ruta de la versión 0.4.0 y las demás hojas de ruta terminadas o sustituidas están en [el archivo](../../archive/roadmaps/) |
| [Hoja de ruta de interfaz y experiencia de usuario](../../archive/roadmaps/ui-ux-roadmap.md) | El detalle de los elementos de interfaz y experiencia de usuario de la hoja de ruta: cómo deberían cambiar las pantallas, por orden, y cómo crece el planificador para estar a la altura de la plataforma |

Estas páginas también se publican como wiki del proyecto, en Forgejo y en GitHub. Edítelas aquí y después compile y suba cada una: cada compilación sustituye esa wiki, y un enlace que no lleva a ninguna parte la detiene. Los enlaces a ficheros fuera de `docs/` adoptan el formato de dirección del host indicado en `--repo-url`.

```bash
python3 docs/build-wiki.py --push                                    # the Forgejo wiki
python3 docs/build-wiki.py --push --remote git@github.com:Cy3brnetics/StorageForge.wiki.git \
    --repo-url https://github.com/Cy3brnetics/StorageForge          # the GitHub wiki
```

GitHub solo crea la wiki de un repositorio cuando se guarda su primera página en el navegador, así que abra la pestaña Wiki y guarde cualquier página una vez antes de la primera subida.

Las capturas de pantalla se tomaron de una instancia local con un host de demostración escaneado (`nas-demo`, el contenedor de `examples/demo`) y el diseño de ejemplo `atlas`.
