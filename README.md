# Al Día para Linux

[![PyPI](https://img.shields.io/badge/PyPI-0.1.0-blue)](https://pypi.org/project/aldia-linux/)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-green)](LICENSE)
[![Pruebas](https://github.com/BV-cs0/aldia-linux/actions/workflows/tests.yml/badge.svg)](https://github.com/BV-cs0/aldia-linux/actions/workflows/tests.yml)

Al Día mantiene Linux al día desde la terminal, en español. Es la versión para Linux de [Al Día para Windows](https://github.com/BV-cs0/aldia):

- Actualiza los paquetes del sistema con apt, dnf, pacman o zypper, y también Flatpak, Snap y el firmware (fwupd).
- Avisa de los fallos de seguridad conocidos que siguen sin corregir, ordenados por riesgo.
- Revisa la seguridad básica del equipo: cortafuegos, actualizaciones automáticas, soporte de la distribución, arranque seguro, cifrado, espacio libre, reinicio pendiente y servicios abiertos a la red.
- Puede ejecutarse sola cada día con un temporizador de systemd, y nunca reinicia el equipo por su cuenta.

## Requisitos

Cualquier distribución con Python 3.9 o más reciente. No necesita nada más: usa lo que ya trae el sistema.

| Gestor | Distribuciones |
| --- | --- |
| apt | Debian, Ubuntu, Linux Mint y derivadas |
| dnf | Fedora, RHEL, AlmaLinux, Rocky Linux |
| pacman | Arch Linux, Manjaro, EndeavourOS |
| zypper | openSUSE Leap y Tumbleweed |
| flatpak, snap | las que los tengan instalados |
| fwupdmgr | firmware de los equipos compatibles con LVFS |

La ejecución diaria necesita systemd. En Arch, la lista de actualizaciones es más fiable con `checkupdates` (paquete `pacman-contrib`).

## Instalación

Con [pipx](https://pipx.pypa.io/):

```bash
pipx install aldia-linux
aldia revisar
```

Para que se ejecute sola cada día:

```bash
sudo "$(command -v aldia)" instalar
```

`instalar` copia el programa a `/opt/aldia`, crea `/etc/aldia/config.json` si no existe, añade el enlace `/usr/local/bin/aldia` y activa el temporizador `aldia.timer`. A partir de ahí basta con `sudo aldia …`.

El servicio corre como root, así que nunca ejecuta el código desde la carpeta de pipx, que tu usuario puede modificar. Antes de activarlo, Al Día comprueba que la copia de `/opt/aldia` y el Python que la ejecuta (`/usr/bin/python3` si es 3.9 o más reciente) solo los puede cambiar root.

El temporizador se dispara a la hora configurada y, si esa vez no pudo (sin red, con poca batería, el equipo apagado), lo vuelve a intentar cada hora hasta las 23:00. Cuando una ejecución programada termina habiendo consultado todas las fuentes, las siguientes esperan 20 horas. Las ejecuciones manuales y las de `--solo` no cuentan para esa espera.

## Órdenes

| Orden | Acción |
| --- | --- |
| `aldia revisar` | Muestra lo pendiente de cada gestor sin tocar nada. Sin sudo usa la última lista descargada por el sistema; con sudo la descarga de nuevo. Sale con código 1 si algún gestor no se pudo consultar. |
| `sudo aldia actualizar` | Actualiza todas las fuentes habilitadas. |
| `aldia actualizar --simular` | Consulta las fuentes y muestra los comandos exactos que se ejecutarían, sin instalar nada. No necesita sudo. |
| `sudo aldia actualizar --solo apt,flatpak` | Limita la ejecución a esas fuentes. |
| `sudo aldia actualizar --solo firmware` | Instala las actualizaciones de firmware (ver más abajo). |
| `sudo aldia actualizar --programado` | Lo que ejecuta el temporizador: respeta la regla de 20 horas y la batería mínima. Añade `--forzar` para omitir la regla de 20 horas. |
| `aldia vulnerabilidades` | Fallos de seguridad conocidos sin corregir, ordenados por riesgo. |
| `aldia salud` | Comprobaciones de seguridad del sistema, de solo lectura. Con sudo muestra también qué programa atiende cada puerto. |
| `aldia informe` | Guarda un informe del equipo en HTML. Usa `--ruta` para elegir dónde. |
| `aldia historial -n 10` | Resume las diez últimas ejecuciones. |
| `aldia config` | Muestra la configuración en uso. |
| `sudo aldia instalar` | Copia Al Día a `/opt/aldia` y programa la ejecución diaria. |
| `sudo aldia desinstalar` | Quita el temporizador y el programa. Añade `--todo` para borrar también la configuración, el historial y los logs. |

Los códigos de salida son 0 si todo fue bien, 1 si falló alguna actualización, 2 si falló la herramienta y 3 si se omitió la ejecución (regla de 20 horas, batería baja u otra ejecución en marcha).

## Qué hace cada gestor

| Fuente | Para consultar | Para actualizar |
| --- | --- | --- |
| apt | `apt-get -s upgrade --with-new-pkgs` (simulación) | `apt-get update` y `apt-get upgrade --with-new-pkgs`, sin preguntas y conservando los ficheros de configuración que hayas cambiado. Nunca desinstala paquetes. |
| dnf | `dnf check-update` y `dnf updateinfo` | `dnf upgrade` |
| pacman | `checkupdates`, o `pacman -Qu` si no está | `pacman -Syu` |
| zypper | `zypper list-updates` | `zypper update` en Leap, `zypper dup` en Tumbleweed |
| flatpak | `flatpak remote-ls --updates --system` | `flatpak update --system`. Las instalaciones de cada usuario no se tocan. |
| snap | `snap refresh --list` | `snap refresh` |
| firmware | `fwupdmgr get-updates` | `fwupdmgr update`, sin reiniciar |

Después de actualizar, Al Día vuelve a consultar: lo que sigue pendiente se anota como fallo, salvo el firmware, que suele terminar de aplicarse al reiniciar. Si zypper se actualiza a sí mismo, Al Día lo lanza una segunda vez. Si pulsas Ctrl+C mientras un gestor instala, Al Día espera a que termine para no dejar el sistema a medias; un segundo Ctrl+C cierra Al Día y el gestor sigue en marcha. Si snapper o timeshift están instalados, antes crea una instantánea del sistema. Si no se puede crear, lo avisa y sigue.

**Firmware.** No se instala solo: `revisar` lo muestra, y se instala con `sudo aldia actualizar --solo firmware` o activando `fuentes.firmware`. Muchas actualizaciones de firmware se terminan de aplicar al reiniciar, con el cargador conectado.

**Arch.** El temporizador solo revisa pacman, porque en Arch a veces hay que intervenir a mano al actualizar. Actualiza con `sudo aldia actualizar --solo pacman` después de leer las noticias de Arch, o activa `pacman.automatico`.

## Fallos de seguridad

Al Día usa los avisos de seguridad de cada distribución. Las distribuciones corrigen fallos sin cambiar la versión del programa, así que buscar por versión en otras bases de datos daría falsos positivos.

| Distribución | De dónde salen los fallos |
| --- | --- |
| Debian, Ubuntu y derivadas | Las actualizaciones del repositorio de seguridad, con sus CVE según [OSV](https://osv.dev) |
| Fedora, RHEL y derivadas | `dnf updateinfo list --security` |
| openSUSE | Los parches de la categoría `security` de zypper |
| Arch Linux | El rastreador de seguridad de Arch ([security.archlinux.org](https://security.archlinux.org)) |

Después cruza los CVE con la lista de CISA de fallos que se están aprovechando ([KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)) y con la probabilidad de que se aprovechen ([EPSS](https://www.first.org/epss/)). El riesgo es **Crítico** si algún fallo se está aprovechando o la distribución lo califica de crítico, **Alto** si lo califica de importante o alto o su EPSS llega al 10 %, **Bajo** si lo califica de bajo, y **Medio** en el resto.

Flatpak, Snap y el firmware no se incluyen en esta comprobación. La ejecución diaria la hace al terminar y anota en el historial los paquetes que siguen con riesgo Crítico o Alto.

## Configuración

`/etc/aldia/config.json`. Edítala con `sudoedit /etc/aldia/config.json`. Si falta una clave o tiene un valor no válido, se usa el valor por defecto y se avisa.

| Clave | Por defecto | Para qué sirve |
| --- | --- | --- |
| `fuentes` | todas activas salvo `firmware` | Habilita o deshabilita `apt`, `dnf`, `pacman`, `zypper`, `flatpak`, `snap` y `firmware`. |
| `excluir` | `[]` | Paquetes, aplicaciones de Flatpak o snaps que no se actualizan nunca. Para el firmware se usa el `DeviceId` que muestra `fwupdmgr get-devices`. |
| `pacman.automatico` | `false` | Si el temporizador también actualiza pacman. |
| `instantanea` | `true` | Crear una instantánea con snapper o timeshift antes de actualizar. |
| `bateriaMinima` | `50` | Con menos batería y sin cargador, la ejecución diaria se pospone. |
| `horaDiaria` | `"12:00"` | Hora de la ejecución diaria. Después de cambiarla, ejecuta `sudo aldia instalar` otra vez. |
| `timeoutMinutos` | `60` | Tiempo máximo de cada comando de actualización. |
| `vulnerabilidades.activado` | `true` | Comprobar los fallos de seguridad al terminar la ejecución diaria. |
| `diasLogs` | `60` | Días que se guardan los logs. |

Con `zypper dup` (Tumbleweed) no se pueden excluir paquetes: bloquéalos con `sudo zypper addlock <paquete>`.

Como root, Al Día solo lee la configuración si es de root y nadie más puede modificarla. Si no lo es, la ignora y usa los valores por defecto.

## Registros

- Historial: `/var/lib/aldia/historial.jsonl`, una línea JSON por ejecución con el resultado de cada paquete.
- Logs: `/var/log/aldia/`, uno por gestor y ejecución con la salida completa de los comandos.
- Salida de la ejecución diaria: `journalctl -u aldia.service`.

## Seguridad

- Los programas se lanzan siempre con una lista de argumentos, nunca a través de un shell. Se buscan solo en las carpetas del sistema y se ejecutan con un entorno mínimo y un tiempo límite.
- Los nombres de paquete se validan antes de pasarlos a un gestor: nunca pueden parecer una opción.
- Como root, Al Día nunca escribe en la carpeta de un usuario. Su caché va a `/var/cache/aldia`, y `aldia informe` con sudo solo guarda en carpetas de root: ejecútalo sin sudo para guardarlo en tu carpeta.
- Todas las consultas a internet son por HTTPS y no siguen redirecciones a HTTP.

## Privacidad

Para los fallos de seguridad, Al Día envía a OSV los nombres y versiones de los paquetes con actualizaciones de seguridad pendientes (solo en Debian, Ubuntu y derivadas). A EPSS le envía los identificadores de los fallos (CVE). De CISA y del rastreador de Arch descarga las listas completas. La comprobación de soporte envía a [endoflife.date](https://endoflife.date) el nombre y la versión de la distribución. No pide cuentas ni envía telemetría. Los gestores de paquetes consultan sus propios repositorios.

El informe se guarda en el fichero que elijas, legible solo por ti. Incluye la distribución, el kernel, el fabricante y el modelo, la CPU y la memoria, los paquetes pendientes con sus versiones, la salud (con los puertos abiertos y el programa que los atiende), los fallos de seguridad y las diez últimas ejecuciones. Omite el nombre del equipo, los usuarios, las direcciones IP y MAC, los números de serie y los mensajes de error de los gestores. Revísalo antes de compartirlo.

El historial (`/var/lib/aldia/historial.jsonl`) lo pueden leer todos los usuarios del equipo, para que `aldia historial` funcione sin sudo. Incluye qué paquetes se actualizaron, cuáles fallaron y cuáles siguen con fallos de seguridad graves.

## Versiones nuevas de Al Día

Al Día nunca se actualiza solo. Si hay una versión nueva en PyPI, lo avisa una vez, en una línea, al usarlo desde una terminal. Para actualizar: `pipx upgrade aldia-linux` y, si usas la ejecución diaria, después `sudo aldia instalar` para renovar la copia de `/opt/aldia`. Para no ver el aviso, define la variable de entorno `ALDIA_SIN_AVISO_VERSION=1`.

## Desarrollo

Pruebas: `python -m unittest discover -s tests`. Simulan la salida de cada gestor y nunca ejecutan programas reales ni salen a internet. En GitHub Actions se ejecutan con Python 3.9 y 3.12, y además se prueban las órdenes de verdad en el Ubuntu del runner, también como root: `revisar`, `actualizar --simular`, `salud`, `instalar` y `desinstalar`.

Publicar una versión: sube la versión en `pyproject.toml`, `src/aldia_linux/__init__.py` y la insignia de este README, y crea una release en GitHub. El flujo `publish.yml` la publica en PyPI con trusted publishing.

## Licencia

Al Día tiene licencia [MIT](LICENSE): puedes usarlo, copiarlo, cambiarlo y compartirlo libremente, también en otros proyectos, siempre que conserves el aviso de copyright y la licencia.
