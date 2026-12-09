"""Datos del sistema: distribución, batería, reinicio pendiente, cerrojo y rutas seguras."""

from __future__ import annotations

import contextlib
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Optional, Tuple

if TYPE_CHECKING:
    from .contexto import Contexto

_NO_SEGUIR = getattr(os, "O_NOFOLLOW", 0)


def es_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def leer_os_release(raiz: Path) -> dict:
    """Claves de /etc/os-release (o /usr/lib/os-release) sin comillas."""
    for ruta in (raiz / "etc/os-release", raiz / "usr/lib/os-release"):
        try:
            texto = ruta.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        datos = {}
        for linea in texto.splitlines():
            clave, igual, valor = linea.partition("=")
            if igual and clave.strip() and not clave.startswith("#"):
                datos[clave.strip()] = valor.strip().strip('"').strip("'")
        return datos
    return {}


def nombre_distro(os_release: dict) -> str:
    return os_release.get("PRETTY_NAME") or os_release.get("NAME") or "Linux"


def _leer(ruta: Path) -> str:
    try:
        return ruta.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def bateria(raiz: Path) -> Optional[Tuple[int, bool]]:
    """(porcentaje, conectado a la corriente) o None si el equipo no tiene batería."""
    carpeta = raiz / "sys/class/power_supply"
    try:
        fuentes = sorted(carpeta.iterdir())
    except OSError:
        return None
    porcentaje, corriente, descargando = None, False, False
    for fuente in fuentes:
        tipo = _leer(fuente / "type")
        if tipo == "Mains" and _leer(fuente / "online") == "1":
            corriente = True
        elif tipo == "Battery" and _leer(fuente / "scope") != "Device":
            capacidad = _leer(fuente / "capacity")
            if capacidad.isdigit():
                porcentaje = int(capacidad) if porcentaje is None else min(porcentaje, int(capacidad))
            descargando = descargando or _leer(fuente / "status") == "Discharging"
    if porcentaje is None:
        return None
    return porcentaje, corriente or not descargando


def reinicio_pendiente(ctx: "Contexto") -> Tuple[Optional[bool], str]:
    """(True/False/None si no se sabe, motivo). Nunca reinicia."""
    raiz = ctx.rutas.raiz
    for ruta in (raiz / "run/reboot-required", raiz / "var/run/reboot-required"):
        if ruta.exists():
            return True, "el sistema lo ha pedido tras actualizar"
    if ctx.existe("needs-restarting"):
        r = ctx.ejecutar(["needs-restarting", "-r"], timeout=120)
        if r.codigo == 1:
            return True, "hay componentes del sistema actualizados que necesitan reiniciar"
        if r.codigo == 0:
            return False, ""
    if ctx.existe("zypper"):
        r = ctx.ejecutar(["zypper", "--non-interactive", "needs-rebooting"], timeout=120)
        if r.codigo == 102:
            return True, "zypper indica que hace falta reiniciar"
        if r.codigo == 0:
            return False, ""
    modulos = [raiz / "lib/modules", raiz / "usr/lib/modules"]
    if ctx.kernel and any(m.is_dir() for m in modulos):
        if not any((m / ctx.kernel).exists() for m in modulos):
            return True, "el kernel en uso ya no está instalado; reinicia para usar el nuevo"
        return False, ""
    return None, ""


@contextlib.contextmanager
def cerrojo(ruta: Path) -> Iterator[bool]:
    """Impide dos ejecuciones a la vez. Devuelve False si otra ya lo tiene."""
    try:
        import fcntl
    except ImportError:  # fuera de Linux (solo en pruebas)
        yield True
        return
    ruta.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(ruta, os.O_RDWR | os.O_CREAT | _NO_SEGUIR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def problema_de_seguridad_en_ruta(ruta: Path) -> Optional[str]:
    """Comprueba que la ruta y todas sus carpetas son de root y que nadie más puede escribir.

    Es la condición para que el servicio, que corre como root, ejecute o lea algo de ahí:
    si otro usuario pudiera cambiarlo, podría hacerse root. Devuelve el problema o None.
    """
    if not hasattr(os, "geteuid"):
        return None
    actual = Path(os.path.abspath(ruta))
    for parte in [actual, *actual.parents]:
        try:
            info = os.lstat(parte)
        except OSError as e:
            return f"no se puede comprobar {parte}: {e.strerror}"
        if stat.S_ISLNK(info.st_mode):
            destino = Path(os.path.realpath(parte))
            problema = problema_de_seguridad_en_ruta(destino)
            if problema:
                return problema
            continue
        if info.st_uid != 0:
            return f"{parte} no pertenece a root"
        if info.st_mode & 0o022:
            return f"otros usuarios pueden modificar {parte}"
    return None
