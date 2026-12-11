[English](../concepts.md) | [Deutsch](../de/concepts.md) | [Français](../fr/concepts.md) | **Español** | [Italiano](../it/concepts.md)

> **Nota:** este documento es una traducción del original en inglés, [concepts.md](../concepts.md), en el commit `8fee5da7`. Si hay discrepancias, prevalece la versión inglesa.

# Conceptos

## Las piezas

```text
           hosts (no agent)                               StorageForge
 ┌──────────────────────────────┐   ssh, key from vault   ┌─────────────────────────────────────────────┐
 │ find, findmnt, lsblk, df,    │ ◄────────────────────── │ scanner ─► index (SQLite or PostgreSQL)     │
 │ zpool, git, docker (read)    │                         │              │                              │
 │                              │                         │   design ◄───┴──► graph, topology, reports  │
 │ storageforge-run   (deploys) │ ◄── signed scripts ──── │   plans: changes · moves · shares · tasks   │
 │ storageforge-job   (jobs)    │ ── run reports ───────► │     └► check against the index              │
 └──────────────────────────────┘                         │     └► script (download) or deploy (signed) │
                                                          └─────────────────────────────────────────────┘
```

| Pieza | Qué es | Dónde vive |
| :--- | :--- | :--- |
| **Bóveda** (vault) | Claves privadas SSH, cifradas con una clave derivada de `STORAGEFORGE_VAULT_SECRET` | `ssh_keys`, `key_bindings`, `vault_meta` |
| **Vinculación** (binding) | Qué clave y qué usuario llegan a qué host, patrón glob o CIDR, y para qué (`scan`, `checksum`, `deploy`) | `key_bindings` |
| **Escaneo** (scan) | Un recorrido de solo lectura de un host: el inventario y, después, cada fichero de cada punto de montaje elegible | `scans`, `hosts`, `mounts` |
| **Índice** (index) | Cada fichero y carpeta que han encontrado los escaneos, actualizado comparando cada escaneo con el anterior | `directories`, `file_records`, `file_changes` |
| **Diseño** (design) | El blueprint `storageforge/v1` de un host: lo que encontró el escaneo más lo que solo usted sabe (niveles, protección, exportaciones, enlaces) | `blueprints` |
| **Grafo** (graph) | Hosts, pools, sistemas de ficheros, puntos de montaje y enlaces simbólicos con su estado 3-2-1, reconstruidos a partir del índice y el diseño | `graph_nodes`, `graph_edges` |
| **Plan** | Una lista ordenada de pasos en uno o varios hosts: un plan de cambios, un plan de traslado, los recursos compartidos de un host o una tarea | `change_plans`, `move_plans`, `blueprints`, `storage_tasks` |
| **Despliegue** (deploy) | Un plan ejecutado en sus hosts mediante `storageforge-run`, que solo ejecuta scripts firmados por StorageForge | `deploy_runs`, `deployed`, `jobs` |
| **Registro de auditoría** (audit log) | Cada conexión, escaneo, inicio de sesión, guardado de plan y despliegue, encadenados con un HMAC | `audit_log` |

## El flujo

1. **Escanear.** StorageForge se conecta con una clave vinculada de la bóveda y lee el host. No se escribe nada en él.
2. **Consultar.** La topología, el grafo, la búsqueda y los paneles de inventario responden desde el índice. Nunca se conectan a un host.
3. **Diseñar.** Marque niveles, protección, exportaciones y enlaces previstos en la topología o en el planificador, y después pulse **Save design**. El diseño sobrevive a los nuevos escaneos: el hardware vuelve del escaneo y la intención se mantiene.
4. **Planificar.** Prepare cambios, traslados, recursos compartidos o una tarea. Cada uno se comprueba contra el índice mientras lo edita.
5. **Actuar.** Descargue el script y ejecútelo usted mismo, o despliéguelo con **Deploy**. En ambos casos, primero informa y solo cambia cosas cuando se le pide.
6. **Volver a escanear.** El siguiente escaneo muestra el resultado y señala la *deriva* (drift) si algo desplegado se ha cambiado a mano.

## Las reglas

Todas las funciones siguen las mismas reglas. Si añade una, sígalas también; la [auditoría](../audit-2026-10-29.md) enumera los sitios que aún no las cumplen.

**Lectura**

1. **Los escaneos solo leen.** Un escaneo ejecuta `find`, `findmnt`, `lsblk`, `df` y compañía bajo `nice`/`ionice`. Cambiar un host es siempre un paso aparte y explícito.
2. **Las vistas responden desde el índice.** La navegación, las comprobaciones, la búsqueda, los paneles de Docker y Git y el planificador nunca abren una conexión SSH. Lo que se haya creado desde el último escaneo aparece tras el siguiente.
3. **Un recorrido fallido no borra nada.** Un flujo truncado, un error de SSH o la desaparición repentina de más de la mitad de un punto de montaje dejan el índice como estaba.

**Planificación**

4. **Comprobaciones antes que scripts.** Cada tipo de plan tiene una comprobación que lo recorre por orden contra el índice (los pasos posteriores ven lo que crean los anteriores) y devuelve `ok`, `warn` o `crit` para cada paso.
5. **Su intención es suya.** Lo que el escaneo no puede saber (niveles, protección, exportaciones, enlaces, distribución) se conserva entre escaneos y al usar **Refresh from latest scan**.
6. **Los identificadores son palabras seguras.** El texto de diseños y planes no puede contener caracteres de control ni `< > " \``, y los nombres (dispositivos, pools, datasets, subvolúmenes) solo contienen lo que aceptan sus herramientas, de modo que nada de lo que se escriba puede escapar de una línea de un script generado o de una página.

**Cambios**

7. **Primero, informar.** Un script generado que se ejecuta sin opciones solo informa, con las mismas palabras en todas partes: `ok` (ya está así), `missing` (cambiaría) y `conflict` (bloqueado). Para cambiar cosas hace falta una opción de modo:

   | Script | Opción que cambia cosas | Cerrojo adicional |
   | :--- | :--- | :--- |
   | `changes-<plan>.sh` | `--apply` | `--destructive` para particionar, formatear y añadir dispositivo |
   | `shares-<host>.sh` | `--apply` | |
   | `<move plan>.sh` | `--run`, `--verify`, `--cutover`, `--install` | `--cutover` solo tras una verificación limpia |
   | `task-<name>.sh` | `--run`, `--install`, `--uninstall` | |

   `--apply` hace que un host coincida con una descripción (converge); `--run` realiza una acción (se repite).
8. **Idempotente.** Cada paso mira antes de actuar, así que, si se vuelve a ejecutar tras un fallo, continúa donde se detuvo.
9. **No se borra nada salvo que elija un paso que borre.** Los pasos que lo hacen lo dicen, y se marcan como destructivos cuando pueden perder datos: el borrado seguro y el borrado seguro completo, una réplica con borrado, la poda de instantáneas en una tarea, la reducción de una retención y la retención de un paso de copia de seguridad, que olvida instantáneas. Todo lo demás conserva lo que sustituye. La papelera va a la única papelera del host, `.storageforge-trash/<date>/<the whole path>`, en la unidad local con más espacio libre en el momento de ejecutar el script (`SF_TRASH_HOME=/somewhere` permite elegirla); un origen trasladado pasa a llamarse `<name>.migrated-<date>`; una carpeta convertida en subvolumen deja su original en la papelera; fstab y `smb.conf` se copian antes de cada edición y se restauran si falla la verificación.
10. **Destructivo significa tres cerrojos.** Las tareas sobre unidades exigen escribir el dispositivo dos veces en el plan, `--destructive` en la línea de comandos y que el dispositivo no esté montado, ni en uso como swap, ni forme parte de un RAID, LVM o LUKS.
11. **Todo script se ejecuta en cualquier sitio.** `--host [user@]host` copia el script a esa máquina y lo ejecuta allí con sudo. Su agente SSH solo se reenvía con `--forward-agent`.

**Confianza**

12. **Los secretos nunca tocan el disco en claro.** Las claves se descifran en memoria bloqueada y se entregan a un `ssh-agent` de corta vida en tmpfs. Las contraseñas de los pasos de configuración puntuales (instalación de claves, acceso de escaneo, acceso de despliegue) van a una única sesión SSH mediante un asistente askpass y nunca se almacenan ni se registran. *La excepción del propietario, para las claves de repositorio:* una prueba de restauración o un [trabajo de copia de seguridad](../backup-jobs.md#the-repository-key) guarda la clave de su repositorio restic, Borg o Kopia, y un trabajo de copia de seguridad también sus credenciales de almacenamiento, en un fichero accesible solo para root en su host, de modo que las copias programadas sigan funcionando aunque StorageForge haya desaparecido (regla 16). Como alternativa, un trabajo de copia de seguridad puede recibir su clave en cada ejecución, sin que llegue a guardarse en el host.
13. **Los comandos en hosts exigen una contraseña reciente.** Todo lo que se ejecute en un host desde la interfaz web vuelve a pedir la contraseña, salvo que la haya escrito en los últimos 5 minutos.
14. **Todo se audita.** El registro de auditoría es de solo anexado y está encadenado con hashes; `audit verify` detecta una fila editada, borrada o reordenada.
15. **Un nombre no demuestra nada.** Los hosts quedan fijados a sus claves de host SSH y a su identificador de máquina. Se rechaza una máquina que reclame un nombre ya indexado, y un despliegue firmado solo se ejecuta en la máquina para la que se firmó.

**Independencia**

16. **Lo que crea StorageForge le sobrevive.** StorageForge es un cliente SSH con extras, y sus hosts no dependen de él. Un recurso compartido, un pool, una programación, un trabajo, un túnel o una regla de cortafuegos que haya configurado sigue funcionando cuando el controlador está caído, y sigue funcionando aunque el controlador y su base de datos desaparezcan para siempre. Por eso todo lo que se instala en un host es completo por sí mismo: un script o una unidad generados llevan sus propias funciones auxiliares y no llaman a nada del controlador que necesiten para funcionar. Informar al controlador es un extra, y un host que no puede alcanzarlo continúa. (El propietario, 2026-11-26.) La única excepción es un trabajo de copia de seguridad cuya clave de repositorio se entrega en cada ejecución: StorageForge inicia cada una de sus ejecuciones, así que sus copias se detienen mientras StorageForge está caído, por decisión del propietario y tal como indica el paso ([Trabajos de copia de seguridad](../backup-jobs.md#released-at-each-run)).

## Colores de estado

El grafo y la topología colorean cada nodo según la regla 3-2-1:

| Color | Estado | Significado |
| :--- | :--- | :--- |
| 🟢 | protected | Instantáneas y una copia externa validada |
| 🟡 | local-only | Un solo emplazamiento, o una copia desactualizada |
| 🔴 | broken | Enlace roto, destino fuera de línea, pool averiado |
| gris | unknown | Aún no hay datos de protección |

Los pools y los hosts adoptan el peor estado de lo que contienen. Un escaneo no puede ver la política de sincronización, instantáneas o copias de seguridad, así que un host recién escaneado aparece en gris hasta que su diseño indique otra cosa.

## Términos usados en estas páginas

| Término | Significado |
| :--- | :--- |
| **Changes** (cambios) | Planes de cambios preparados (carpetas, btrfs, puntos de montaje, unidades). La CLI los llama `plan`, porque `changes` ya enumera los cambios de ficheros entre escaneos. La API es `/api/changes`. |
| **Moves** (traslados) | Planes de traslado: pasos de rsync, rsnapshot y réplica de git entre carpetas, y pasos de copia de seguridad hacia un repositorio restic, Borg o Kopia |
| **Shares** (recursos compartidos) | Exportaciones NFS y SMB en el diseño de un host |
| **Tasks** (tareas) | Pequeños programas construidos con bloques que se ejecutan en un host, a mano o con un temporizador |
| **Jobs** (trabajos) | Los pasos de un plan de traslado una vez desplegados, ejecutados por `storageforge-job` desde temporizadores de systemd |
| **Runner** | `storageforge-run`, que verifica y ejecuta scripts firmados como root en un host |
