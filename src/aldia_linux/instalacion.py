"""Órdenes «instalar» y «desinstalar»: copia en /opt/aldia y temporizador de systemd.

El servicio corre como root, así que nunca ejecuta el código desde donde lo instaló pip
(por ejemplo ~/.local, que el usuario puede cambiar): «instalar» lo copia a /opt/aldia, que
solo puede modificar root, y comprueba que el intérprete de Python también es solo de root.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional

from . import config as configuracion
from .contexto import Contexto
from .ficheros import crear_carpeta, escribir
from .sistema import problema_de_seguridad_en_ruta

UNIDAD = "aldia"
INTERPRETE_SISTEMA = "/usr/bin/python3"
LANZADOR = "aldia"
_COMPRUEBA_VERSION = "import sys; print(sys.version_info >= (3, 9))"


def calendario(hora: str) -> str:
    """Cada hora desde la hora diaria hasta las 23: la regla de 20 h evita repetir el trabajo."""
    hh, mm = hora.split(":")
    return f"*-*-* {hh}..23:{mm}:00" if int(hh) < 23 else f"*-*-* 23:{mm}:00"


def texto_servicio(interprete: str, lanzador: Path) -> str:
    return ("[Unit]\nDescription=Al Día: actualiza el sistema\n"
            "Wants=network-online.target\nAfter=network-online.target\n\n"
            "[Service]\nType=oneshot\n"
            f"ExecStart={interprete} -I {lanzador} actualizar --programado\n"
            "Nice=10\nIOSchedulingClass=idle\nTimeoutStartSec=6h\nUMask=0022\n")


def texto_temporizador(hora: str) -> str:
    return ("[Unit]\nDescription=Al Día: ejecución diaria\n\n"
            f"[Timer]\nOnCalendar={calendario(hora)}\nRandomizedDelaySec=10min\nPersistent=true\n\n"
            "[Install]\nWantedBy=timers.target\n")


def texto_lanzador(interprete: str, carpeta: Path) -> str:
    return (f"#!{interprete} -I\n"
            '"""Lanzador de Al Día instalado con «aldia instalar»."""\n'
            "import sys\n"
            f"sys.path.insert(0, {str(carpeta)!r})\n"
            "from aldia_linux.cli import main\n"
            "sys.exit(main())\n")


def elegir_interprete(ctx: Contexto) -> Optional[str]:
    """/usr/bin/python3 si es 3.9 o más reciente; si no, el que está ejecutando Al Día."""
    candidatos = [INTERPRETE_SISTEMA, os.path.realpath(sys.executable)]
    for candidato in dict.fromkeys(candidatos):
        if not os.path.isfile(candidato) or problema_de_seguridad_en_ruta(Path(candidato)):
            continue  # nunca se ejecuta como root un intérprete que otro usuario pueda cambiar
        r = ctx.ejecutar([candidato, "-I", "-c", _COMPRUEBA_VERSION], timeout=30)
        if r.ok and r.salida.strip() == "True":
            return candidato
    return None


def _copiar_programa(ctx: Contexto, interprete: str) -> Path:
    destino = ctx.rutas.programa
    nuevo = destino.with_name(destino.name + ".nuevo")
    for ruta in (destino, nuevo):
        if ruta.is_symlink():
            raise OSError(f"{ruta} es un enlace simbólico; bórralo a mano")
    if nuevo.exists():
        shutil.rmtree(nuevo)
    crear_carpeta(destino.parent, 0o755)
    os.mkdir(nuevo, 0o755)
    shutil.copytree(Path(__file__).resolve().parent, nuevo / "aldia_linux",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for carpeta, subcarpetas, ficheros in os.walk(nuevo):
        os.chmod(carpeta, 0o755)
        for f in ficheros:
            os.chmod(os.path.join(carpeta, f), 0o644)
    escribir(nuevo / LANZADOR, texto_lanzador(interprete, destino), modo=0o755)
    os.chmod(nuevo / LANZADOR, 0o755)
    if destino.exists():
        shutil.rmtree(destino)
    os.rename(nuevo, destino)
    return destino / LANZADOR


def _enlazar(ctx: Contexto, lanzador: Path, avisos: List[str]) -> None:
    enlace = ctx.rutas.enlace
    if enlace.is_symlink() and os.readlink(enlace) == str(lanzador):
        return
    if enlace.exists() or enlace.is_symlink():
        avisos.append(f"{enlace} ya existe y no es de Al Día: no se toca. Usa sudo {lanzador}")
        return
    crear_carpeta(enlace.parent, 0o755)
    os.symlink(lanzador, enlace)


def _systemctl(ctx: Contexto, *argumentos: str) -> str:
    r = ctx.ejecutar(["systemctl", *argumentos], timeout=120)
    return "" if r.ok else f"systemctl {' '.join(argumentos)}: {r.resumen_error()}"


def instalar(ctx: Contexto, config: dict) -> int:
    if not ctx.es_root:
        ctx.decir("Instalar necesita permisos de administrador: sudo aldia instalar")
        return 2
    if not ctx.existe("systemctl"):
        ctx.decir("Este sistema no usa systemd: no se puede programar la ejecución diaria.")
        return 2
    interprete = elegir_interprete(ctx)
    if interprete is None:
        ctx.decir("No hay un Python 3.9 o más reciente que solo pueda modificar root (se buscó "
                  f"{INTERPRETE_SISTEMA}). Instálalo con el gestor de paquetes del sistema.")
        return 2
    avisos: List[str] = []
    carpeta = ctx.rutas.programa.parent
    problema = problema_de_seguridad_en_ruta(carpeta) if carpeta.exists() else None
    if problema:
        ctx.decir(f"No se instala el servicio: {problema}. Solo root debería poder escribir en {carpeta} "
                  f"(sudo chown root:root {carpeta} && sudo chmod 755 {carpeta}).")
        return 2
    try:
        lanzador = _copiar_programa(ctx, interprete)
        problema = problema_de_seguridad_en_ruta(lanzador)
        if problema:
            ctx.decir(f"No se instala el servicio: {problema}.")
            return 2
        crear_carpeta(ctx.rutas.etc, 0o755)
        if not ctx.rutas.config.exists():
            escribir(ctx.rutas.config, configuracion.texto_predeterminado(), modo=0o644)
        escribir(ctx.rutas.systemd / f"{UNIDAD}.service", texto_servicio(interprete, lanzador), modo=0o644)
        escribir(ctx.rutas.systemd / f"{UNIDAD}.timer", texto_temporizador(config["horaDiaria"]), modo=0o644)
        _enlazar(ctx, lanzador, avisos)
    except OSError as e:
        ctx.decir(f"No se pudo instalar: {e}")
        return 2
    for paso in (("daemon-reload",), ("enable", "--now", f"{UNIDAD}.timer")):
        error = _systemctl(ctx, *paso)
        if error:
            ctx.decir(f"No se pudo activar el temporizador: {error}")
            return 2
    for aviso in avisos:
        ctx.decir(f"Aviso: {aviso}")
    ctx.decir(f"Al Día está instalado en {ctx.rutas.programa} y se ejecutará cada día a partir de las "
              f"{config['horaDiaria']} (si no puede, lo vuelve a intentar cada hora hasta las 23:00).")
    ctx.decir(f"Configuración: {ctx.rutas.config}. Si cambias «horaDiaria», ejecuta de nuevo sudo aldia instalar.")
    return 0


def _borrar(ruta: Path) -> None:
    if ruta.is_symlink():
        ruta.unlink()
    elif ruta.is_dir():
        shutil.rmtree(ruta)
    elif ruta.exists():
        ruta.unlink()


def desinstalar(ctx: Contexto, todo: bool) -> int:
    if not ctx.es_root:
        ctx.decir("Desinstalar necesita permisos de administrador: sudo aldia desinstalar")
        return 2
    errores = []
    if ctx.existe("systemctl"):
        error = _systemctl(ctx, "disable", "--now", f"{UNIDAD}.timer")
        if error and (ctx.rutas.systemd / f"{UNIDAD}.timer").exists():
            errores.append(error)
    enlace = ctx.rutas.enlace
    lanzador = ctx.rutas.programa / LANZADOR
    rutas = [ctx.rutas.systemd / f"{UNIDAD}.service", ctx.rutas.systemd / f"{UNIDAD}.timer", ctx.rutas.programa]
    if enlace.is_symlink() and os.readlink(enlace) == str(lanzador):
        rutas.append(enlace)
    if todo:
        rutas += [ctx.rutas.etc, ctx.rutas.datos, ctx.rutas.logs, ctx.rutas.cache_sistema]
    for ruta in rutas:
        try:
            _borrar(ruta)
        except OSError as e:
            errores.append(f"{ruta}: {e}")
    if ctx.existe("systemctl"):
        _systemctl(ctx, "daemon-reload")
    for error in errores:
        ctx.decir(f"Error: {error}")
    ctx.decir("Al Día se ha desinstalado" + (" junto con su configuración y su historial." if todo else
                                              ". La configuración y el historial se conservan (usa --todo para borrarlos)."))
    return 2 if errores else 0
