"""Comprobaciones de seguridad del sistema, todas de solo lectura."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Callable, List, Optional, Tuple

from . import sistema
from .contexto import Contexto
from .ficheros import Cache
from .red import ErrorRed, obtener_json
from .salida import plural, tabla

BIEN, AVISO, MAL, DESCONOCIDO = "bien", "aviso", "mal", "desconocido"
ETIQUETA = {BIEN: "Bien", AVISO: "Aviso", MAL: "Mal", DESCONOCIDO: "?"}
GB = 1024 ** 3
SIETE_DIAS = 7 * 24 * 3600
DIAS_AVISO_SOPORTE = 90
URL_EOL = "https://endoflife.date/api/{producto}/{ciclo}.json"
VARIABLE_SECURE_BOOT = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

PRODUCTO_EOL = {"ubuntu": "ubuntu", "debian": "debian", "fedora": "fedora", "linuxmint": "linuxmint",
                "opensuse-leap": "opensuse", "rhel": "rhel", "almalinux": "almalinux", "rocky": "rocky-linux",
                "centos": "centos"}
CONTINUAS = {"arch", "manjaro", "endeavouros", "opensuse-tumbleweed", "opensuse-slowroll", "gentoo", "void"}
TEMPORIZADORES_DNF = ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer")

PUERTOS_SENSIBLES = {
    21: "FTP: servicio antiguo sin cifrar",
    23: "Telnet: servicio antiguo sin cifrar",
    111: "rpcbind: casi nunca hace falta abierto a la red",
    139: "compartir archivos (Samba): no debería estar abierto en redes públicas",
    445: "compartir archivos (Samba): no debería estar abierto en redes públicas",
    3306: "base de datos MySQL/MariaDB: normalmente solo debe atender a este equipo",
    3389: "escritorio remoto: desactívalo si no lo usas",
    5432: "base de datos PostgreSQL: normalmente solo debe atender a este equipo",
    5900: "control remoto VNC: desactívalo si no lo usas",
    5901: "control remoto VNC: desactívalo si no lo usas",
    6379: "Redis: no debería estar abierto a la red",
    27017: "MongoDB: no debería estar abierto a la red",
}


@dataclass(frozen=True)
class Comprobacion:
    id: str
    nombre: str
    estado: str
    detalle: str
    explicacion: str = ""


@dataclass(frozen=True)
class Servicio:
    protocolo: str
    puerto: int
    programa: str
    riesgo: str = ""


def _salida(ctx: Contexto, argv: List[str]) -> Optional[str]:
    if not ctx.existe(argv[0]):
        return None
    r = ctx.ejecutar(argv, timeout=60)
    return r.salida.strip() if r.ok else None


def cortafuegos(ctx: Contexto) -> Comprobacion:
    nombre = "Cortafuegos"
    estado = _salida(ctx, ["firewall-cmd", "--state"])
    if estado == "running":
        return Comprobacion("cortafuegos", nombre, BIEN, "firewalld está activo")
    if ctx.existe("ufw"):
        texto = _salida(ctx, ["ufw", "status"])
        if texto and "Status: active" in texto:
            return Comprobacion("cortafuegos", nombre, BIEN, "ufw está activo")
        if texto and "inactive" in texto:
            return Comprobacion("cortafuegos", nombre, MAL, "ufw está instalado pero desactivado",
                                "Actívalo con: sudo ufw enable")
        if not ctx.es_root:
            return Comprobacion("cortafuegos", nombre, DESCONOCIDO, "ufw necesita sudo para decir su estado")
    if ctx.existe("firewall-cmd"):
        return Comprobacion("cortafuegos", nombre, MAL, "firewalld está instalado pero parado",
                            "Arráncalo con: sudo systemctl enable --now firewalld")
    if ctx.es_root and ctx.existe("nft"):
        reglas = _salida(ctx, ["nft", "list", "ruleset"]) or ""
        if "hook input" in reglas:
            return Comprobacion("cortafuegos", nombre, BIEN, "hay reglas de nftables para el tráfico entrante")
    return Comprobacion("cortafuegos", nombre, AVISO, "no hay ningún cortafuegos activo",
                        "Sin cortafuegos, cualquier servicio abierto queda expuesto a la red. Instala ufw o firewalld.")


def _temporizador_activo(ctx: Contexto, unidad: str) -> bool:
    return _salida(ctx, ["systemctl", "is-enabled", unidad]) == "enabled"


def actualizaciones_automaticas(ctx: Contexto) -> Comprobacion:
    nombre = "Actualizaciones automáticas"
    if _temporizador_activo(ctx, "aldia.timer"):
        return Comprobacion("automaticas", nombre, BIEN, "Al Día se ejecuta cada día")
    carpeta = ctx.rutas.raiz / "etc/apt/apt.conf.d"
    if ctx.existe("unattended-upgrade") and carpeta.is_dir():
        patron = re.compile(r'APT::Periodic::Unattended-Upgrade\s+"1"')
        for f in sorted(carpeta.iterdir()):
            try:
                if patron.search(f.read_text(encoding="utf-8", errors="replace")):
                    return Comprobacion("automaticas", nombre, BIEN, "unattended-upgrades instala las de seguridad")
            except OSError:
                continue
    for unidad in TEMPORIZADORES_DNF:
        if _temporizador_activo(ctx, unidad):
            return Comprobacion("automaticas", nombre, BIEN, f"{unidad} está activado")
    return Comprobacion("automaticas", nombre, AVISO, "nada instala las actualizaciones por sí solo",
                        "Prográmalo con: sudo aldia instalar")


def _fecha(valor: object) -> Optional[date]:
    try:
        return date.fromisoformat(str(valor))
    except ValueError:
        return None


def evaluar_soporte(datos: dict, hoy: date, distro: str) -> Comprobacion:
    nombre = "Soporte de la distribución"
    eol = datos.get("eol")
    if eol is False:
        return Comprobacion("soporte", nombre, BIEN, f"{distro} sigue con soporte")
    fin = _fecha(eol)
    if eol is True or (fin and fin < hoy):
        extendido = _fecha(datos.get("extendedSupport"))
        extra = (f" Hay soporte ampliado (de pago o con suscripción) hasta {extendido}."
                 if extendido and extendido >= hoy else "")
        return Comprobacion("soporte", nombre, MAL, f"{distro} ya no recibe actualizaciones de seguridad"
                            + (f" desde {fin}" if fin else ""),
                            "Actualiza a una versión con soporte." + extra)
    if fin and fin - hoy <= timedelta(days=DIAS_AVISO_SOPORTE):
        return Comprobacion("soporte", nombre, AVISO, f"{distro} deja de tener soporte el {fin}",
                            "Planifica el paso a la siguiente versión.")
    if fin:
        return Comprobacion("soporte", nombre, BIEN, f"{distro} tiene soporte hasta {fin}")
    return Comprobacion("soporte", nombre, DESCONOCIDO, "no se pudo saber la fecha de fin de soporte")


def soporte(ctx: Contexto) -> Comprobacion:
    osr = ctx.os_release or {}
    ident, version, distro = osr.get("ID", ""), osr.get("VERSION_ID", ""), sistema.nombre_distro(osr)
    if ident in CONTINUAS:
        return Comprobacion("soporte", "Soporte de la distribución", BIEN, f"{distro} se actualiza de forma continua")
    producto = PRODUCTO_EOL.get(ident)
    if not producto or not version:
        return Comprobacion("soporte", "Soporte de la distribución", DESCONOCIDO, f"no hay datos de {distro}")
    cache = Cache(ctx.carpeta_cache())
    ciclos = list(dict.fromkeys([version, version.split(".")[0]]))
    for ciclo in ciclos:
        clave = f"eol-{producto}-{ciclo}"
        datos = cache.leer(clave, SIETE_DIAS, ctx.ahora())
        if datos is None:
            try:
                datos = obtener_json(ctx.http, URL_EOL.format(producto=producto, ciclo=ciclo))
            except ErrorRed:
                continue
            cache.guardar(clave, datos, ctx.ahora())
        if isinstance(datos, dict):
            return evaluar_soporte(datos, ctx.ahora().date(), distro)
    return Comprobacion("soporte", "Soporte de la distribución", DESCONOCIDO,
                        "no se pudo consultar endoflife.date")


def arranque_seguro(ctx: Contexto) -> Comprobacion:
    nombre = "Arranque seguro"
    if not (ctx.rutas.raiz / "sys/firmware/efi").is_dir():
        return Comprobacion("arranque", nombre, DESCONOCIDO, "el equipo arranca en modo BIOS heredado")
    try:
        valor = (ctx.rutas.raiz / VARIABLE_SECURE_BOOT).read_bytes()
    except OSError:
        return Comprobacion("arranque", nombre, DESCONOCIDO, "no se pudo leer el estado")
    if valor[-1:] == b"\x01":
        return Comprobacion("arranque", nombre, BIEN, "activado")
    return Comprobacion("arranque", nombre, AVISO, "desactivado",
                        "Impide que arranque software no firmado. Se activa en la configuración UEFI del equipo.")


def cifrado(ctx: Contexto) -> Comprobacion:
    nombre = "Cifrado del disco"
    origen = _salida(ctx, ["findmnt", "-n", "-o", "SOURCE", "/"])
    if not origen:
        return Comprobacion("cifrado", nombre, DESCONOCIDO, "no se pudo saber de qué disco arranca")
    dispositivo = origen.split("[")[0]
    if not dispositivo.startswith("/dev/"):
        return Comprobacion("cifrado", nombre, DESCONOCIDO, "el sistema no está en un disco local")
    tipos = (_salida(ctx, ["lsblk", "-n", "-s", "-o", "TYPE", dispositivo]) or "").split()
    if "crypt" in tipos:
        return Comprobacion("cifrado", nombre, BIEN, "el disco del sistema está cifrado")
    if not tipos:
        return Comprobacion("cifrado", nombre, DESCONOCIDO, "no se pudo comprobar")
    return Comprobacion("cifrado", nombre, AVISO, "el disco del sistema no está cifrado",
                        "Si te roban el equipo pueden leer tus archivos. El cifrado (LUKS) se elige al instalar.")


def espacio(ctx: Contexto) -> Comprobacion:
    nombre = "Espacio libre"
    try:
        uso = shutil.disk_usage(ctx.rutas.raiz)
    except OSError:
        return Comprobacion("espacio", nombre, DESCONOCIDO, "no se pudo medir")
    libre, porcentaje = uso.free, 100 * uso.free / uso.total if uso.total else 0
    detalle = f"{libre / GB:.1f} GB libres ({porcentaje:.0f} %)"
    if porcentaje < 5 or libre < 5 * GB:
        return Comprobacion("espacio", nombre, MAL, detalle, "Sin espacio, las actualizaciones fallan a medias.")
    if porcentaje < 15 or libre < 20 * GB:
        return Comprobacion("espacio", nombre, AVISO, detalle, "Libera espacio antes de que falte.")
    return Comprobacion("espacio", nombre, BIEN, detalle)


def reinicio(ctx: Contexto) -> Comprobacion:
    pendiente, motivo = sistema.reinicio_pendiente(ctx)
    if pendiente:
        return Comprobacion("reinicio", "Reinicio pendiente", AVISO, motivo,
                            "Las correcciones del kernel y de algunas bibliotecas solo se aplican al reiniciar.")
    if pendiente is None:
        return Comprobacion("reinicio", "Reinicio pendiente", DESCONOCIDO, "no se pudo saber")
    return Comprobacion("reinicio", "Reinicio pendiente", BIEN, "no hace falta reiniciar")


def _direccion_y_puerto(local: str) -> Tuple[str, int]:
    direccion, _, puerto = local.rpartition(":")
    direccion = direccion.strip("[]").split("%")[0]
    return direccion, int(puerto) if puerto.isdigit() else -1


def _es_local(direccion: str) -> bool:
    return direccion.startswith("127.") or direccion in ("::1", "localhost")


def parsear_ss(texto: str) -> List[Servicio]:
    vistos = {}
    for linea in texto.splitlines():
        campos = linea.split()
        if len(campos) < 5:
            continue
        direccion, puerto = _direccion_y_puerto(campos[4])
        if puerto < 0 or _es_local(direccion):
            continue
        programa = m.group(1) if (m := re.search(r'users:\(\("([^"]+)"', linea)) else "?"
        servicio = Servicio(campos[0], puerto, programa, PUERTOS_SENSIBLES.get(puerto, ""))
        vistos.setdefault((servicio.protocolo, puerto, programa), servicio)
    return sorted(vistos.values(), key=lambda s: (s.puerto, s.protocolo))


def servicios_abiertos(ctx: Contexto) -> List[Servicio]:
    return parsear_ss(_salida(ctx, ["ss", "-H", "-tulpn"]) or "")


def comprobacion_servicios(servicios: List[Servicio]) -> Comprobacion:
    sensibles = [s for s in servicios if s.riesgo]
    nombre = "Servicios abiertos a la red"
    if sensibles:
        return Comprobacion("servicios", nombre, AVISO, plural(len(sensibles), "servicio sensible abierto a la red",
                                                               "servicios sensibles abiertos a la red"),
                            "Si no usas estos servicios, desactívalos o bloquéalos en el cortafuegos.")
    return Comprobacion("servicios", nombre, BIEN, plural(len(servicios), "servicio abierto", "servicios abiertos"))


COMPROBACIONES: Tuple[Callable[[Contexto], Comprobacion], ...] = (
    cortafuegos, actualizaciones_automaticas, soporte, arranque_seguro, cifrado, espacio, reinicio)


def comprobar(ctx: Contexto) -> Tuple[List[Comprobacion], List[Servicio]]:
    servicios = servicios_abiertos(ctx)
    return [f(ctx) for f in COMPROBACIONES] + [comprobacion_servicios(servicios)], servicios


def mostrar(ctx: Contexto, comprobaciones: List[Comprobacion], servicios: List[Servicio]) -> None:
    bien = sum(1 for c in comprobaciones if c.estado == BIEN)
    ctx.decir(f"{bien} de {len(comprobaciones)} bien\n")
    ctx.decir(tabla(["Comprobación", "Estado", "Detalle"],
                    [[c.nombre, ETIQUETA[c.estado], c.detalle] for c in comprobaciones], [28, 6, 70]))
    consejos = [c for c in comprobaciones if c.estado in (AVISO, MAL) and c.explicacion]
    if consejos:
        ctx.decir("")
        for c in consejos:
            ctx.decir(f"- {c.nombre}: {c.explicacion}")
    if servicios:
        ctx.decir("\nServicios abiertos a la red:")
        ctx.decir(tabla(["Puerto", "Protocolo", "Programa", "Nota"],
                        [[str(s.puerto), s.protocolo, s.programa, s.riesgo] for s in servicios], [6, 9, 24, 70]))
        if not ctx.es_root:
            ctx.decir("(Con sudo se ve qué programa atiende cada puerto.)")
