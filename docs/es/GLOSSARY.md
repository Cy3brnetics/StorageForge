# Glosario de la traducción al español (es-ES)

Términos elegidos para la traducción al español de España de la documentación de StorageForge ([README](../../README.es.md), [índice de la documentación](README.md), [primeros pasos](getting-started.md), [instalación](install.md) y [conceptos](concepts.md)), traducida del original en inglés en el commit `8fee5da7`. Úsese para mantener la coherencia en futuras traducciones o revisiones.

## Criterios generales

- **Tratamiento:** «usted» en las instrucciones (imperativos como «abra», «guarde», «consulte») y estilo impersonal con «se» en las descripciones («se comprueba», «se conserva»). Nunca «tú».
- **Variante:** español de España: «fichero» (no «archivo» en el sentido de *file*), «ordenador»/«máquina», «cortafuegos», «contraseña», «sitio».
- **Sin traducir:** bloques de código, comandos, opciones, claves de configuración, variables de entorno, rutas, URL, nombres de API y nombres de producto (StorageForge, ZFS, LVM, mdadm, Btrfs, SMB, NFS, SSH, Proxmox VE, TrueNAS, Tailscale, WireGuard…). Los comentarios en inglés dentro de los bloques de código también se mantienen, porque los bloques deben ser idénticos byte a byte al original.
- **Etiquetas de la interfaz:** se mantienen en inglés y en negrita tal como aparecen hoy en la interfaz (**Keys → Install on a host**, **Deploy → Set up…**, **Save design**, **Refresh from latest scan**, **Access**, **Scans**, **Topology**…), para que coincidan con lo que el usuario ve en pantalla. Si la interfaz se traduce más adelante, habrá que actualizarlas.
- **Valores que muestra la herramienta:** se mantienen en inglés (`ok`, `missing`, `conflict`, `warn`, `crit`, `ready`, y los estados *protected*, *local-only*, *broken*, *unknown*).
- **Formato de números:** separador de miles con punto (4.710, 2.000). Las fechas se mantienen en formato ISO (2026-11-27) como en el original.
- **Enlaces a páginas no traducidas:** apuntan a la página inglesa (`../<página>.md`) y conservan su ancla inglesa. Los enlaces a las páginas traducidas apuntan a `docs/es/` con el ancla en español.

## Términos

| Inglés | Español elegido | Notas |
| :--- | :--- | :--- |
| agent | agente | |
| alert channel | canal de alerta | |
| allow rule | regla de permiso | |
| audit log | registro de auditoría | |
| append-only | de solo anexado | |
| backup | copia de seguridad | |
| backup job | trabajo de copia de seguridad | |
| bind / binding | vincular / vinculación | Se cita «(binding)» la primera vez en Conceptos |
| blueprint | blueprint | Nombre de formato (`storageforge/v1`); se deja en inglés |
| brake (ransomware) | freno | «el freno en el lado del host» |
| bridge | puente | `br-sforge` |
| capture (a workload) | capturar / captura | |
| change plan | plan de cambios | |
| check | comprobación / comprobar | |
| CLI | la CLI | Femenino |
| cold data | datos fríos | |
| container hardening | bastionado de contenedores | |
| controller | controlador | La máquina que ejecuta StorageForge |
| cutover | migración con corte (cutover) / corte | La opción `--cutover` se mantiene |
| decoy | señuelo | |
| deploy | desplegar / despliegue | |
| deploy access | acceso de despliegue | |
| design | diseño | |
| drift | deriva | Se cita «(drift)» la primera vez en Conceptos |
| enclave (key enclave) | enclave de claves | |
| export (NFS) | exportación | |
| fingerprint | huella | |
| fleet | flota | |
| graph | grafo | |
| guard / guardrail | salvaguarda | |
| health | estado | «estado de protección 3-2-1», «comprobación de estado» |
| host | host | Uso habitual entre administradores de sistemas |
| hub | concentrador (hub) | |
| index | índice | |
| intent | intención | |
| invite link | enlace de invitación | |
| job | trabajo | |
| lab / KVM lab | laboratorio / laboratorio KVM | |
| listener | servicio a la escucha | |
| lock (extra lock, three locks) | cerrojo | «Destructivo significa tres cerrojos» |
| mirror | réplica | «réplica de git» para *git mirror* |
| mode flag | opción de modo | |
| mount | punto de montaje / montaje | |
| move / move plan | traslado / plan de traslado | |
| offsite copy | copia externa | |
| owner | propietario | El autor del proyecto |
| pin (a host key, a certificate) | fijar | «certificado fijado» |
| planner | planificador | La herramienta de diseño `/planner` |
| platform connections | conexiones con plataformas | |
| playbook | playbook / procedimiento | «como un playbook para el almacenamiento»; «procedimientos (playbooks)» en ransomware |
| pool | pool | |
| post-quantum key exchange | intercambio de claves poscuántico | |
| prune | podar / poda | |
| rate-limited | con limitación de frecuencia | |
| release | versión | «cada versión», «Las versiones se etiquetan `vX.Y.Z`» |
| remote (rclone) | remoto de rclone | |
| remote nodes | nodos remotos | |
| report (verb, script output) | informar | «primero, informar» |
| rescan | volver a escanear / nuevo escaneo | |
| retention hold | bloqueo de retención | |
| roadmap | hoja de ruta | |
| rollback | reversión | |
| runner | runner | `storageforge-run`; se mantiene en inglés |
| runtime | entorno de ejecución | |
| scan / scan account | escaneo / cuenta de escaneo | |
| read-only scan access | acceso de escaneo de solo lectura | |
| schedule | programación | |
| second lock | segundo cerrojo | |
| secret (vault secret, session secret) | secreto de la bóveda / secreto de sesión | |
| self-signed | autofirmado | |
| share | recurso compartido | |
| sign in | iniciar sesión | |
| snapshot / snapshot send | instantánea / envío de instantáneas | |
| stack / stack manager | stack / gestor de stacks | |
| stage (changes) | preparar | «cambios preparados» |
| subvolume | subvolumen | |
| suite (tests) | batería de pruebas | |
| tailnet | tailnet | |
| task / storage task | tarea / tarea de almacenamiento | |
| tier | nivel | |
| timer (systemd) | temporizador | |
| topology | topología | |
| trash | papelera | |
| tunnel | túnel | |
| vault | bóveda | Almacén cifrado de claves SSH |
| web UI | interfaz web | |
| workload | carga de trabajo | La página **Workloads** conserva su nombre |
| Toolbox | Toolbox | Nombre propio de la función; «el Toolbox» |
