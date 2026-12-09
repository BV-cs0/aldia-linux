"""Interfaz de línea de comandos."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import List, Optional

from . import __version__, actualizacion, ejecucion, informe, instalacion, registro, salud, vulnerabilidades
from .config import FUENTES, cargar
from .contexto import Contexto
from .red import ErrorRed
from .salida import tabla

EJEMPLOS = """ejemplos:
  aldia revisar                          muestra lo pendiente sin tocar nada
  sudo aldia actualizar --simular        muestra qué se haría, sin instalar
  sudo aldia actualizar                  actualiza todo lo habilitado
  sudo aldia actualizar --solo flatpak   solo esa fuente
  sudo aldia instalar                    programa la ejecución diaria con systemd

Ayuda de cada orden: aldia <orden> -h
"""


class _Formato(argparse.RawDescriptionHelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):  # noqa: ANN001
        return super().add_usage(usage, actions, groups, "uso: " if prefix is None else prefix)


class _Parser(argparse.ArgumentParser):
    """ArgumentParser con la ayuda en español."""

    def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        kwargs.setdefault("formatter_class", _Formato)
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        self._optionals.title = "opciones"
        self._positionals.title = "argumentos"
        self.add_argument("-h", "--help", action="help", help="muestra esta ayuda y sale")

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")


def _fuentes(texto: str) -> tuple:
    elegidas = tuple(dict.fromkeys(f.strip() for f in texto.split(",") if f.strip()))
    desconocidas = [f for f in elegidas if f not in FUENTES]
    if desconocidas or not elegidas:
        raise argparse.ArgumentTypeError(f"fuentes válidas: {', '.join(FUENTES)}")
    return elegidas


def construir_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="aldia", epilog=EJEMPLOS,
                     description="Mantiene Linux al día: paquetes del sistema, Flatpak, Snap y firmware.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}",
                        help="muestra la versión y sale")
    sub = parser.add_subparsers(dest="orden", title="órdenes", metavar="<orden>", parser_class=_Parser)
    sub.add_parser("revisar", help="muestra las actualizaciones pendientes sin tocar nada")
    act = sub.add_parser("actualizar", help="actualiza todas las fuentes habilitadas (root)")
    act.add_argument("--simular", action="store_true", help="consulta y muestra los comandos, sin instalar")
    act.add_argument("--solo", type=_fuentes, default=(), metavar="FUENTES",
                     help=f"solo esas fuentes, separadas por comas ({','.join(FUENTES)})")
    act.add_argument("--programado", action="store_true",
                     help="modo del temporizador: respeta la regla de 20 h y la batería")
    act.add_argument("--forzar", action="store_true", help="con --programado, omite la regla de 20 h")
    sub.add_parser("vulnerabilidades", help="fallos de seguridad conocidos sin corregir")
    sub.add_parser("salud", help="comprobaciones de seguridad del sistema (solo lectura)")
    inf = sub.add_parser("informe", help="guarda un informe del equipo en HTML")
    inf.add_argument("--ruta", type=Path, help="fichero de destino (por defecto, en la carpeta actual)")
    his = sub.add_parser("historial", help="resumen de las últimas ejecuciones")
    his.add_argument("-n", type=int, default=10, help="cuántas ejecuciones (10)")
    sub.add_parser("instalar", help="copia Al Día a /opt/aldia y programa la ejecución diaria (root)")
    des = sub.add_parser("desinstalar", help="quita el temporizador y el programa (root)")
    des.add_argument("--todo", action="store_true", help="borra también la configuración, el historial y los logs")
    sub.add_parser("config", help="muestra la configuración en uso")
    return parser


def _historial(ctx: Contexto, n: int) -> int:
    entradas = registro.leer(ctx.rutas, max(n, 1))
    if not entradas:
        ctx.decir("Todavía no hay ejecuciones.")
        return 0
    filas = []
    for e in reversed(entradas):
        estados = [el.get("estado") for el in e.get("elementos", [])]
        errores = [f for f, d in (e.get("fuentes") or {}).items() if isinstance(d, dict) and d.get("estado") != "ok"]
        filas.append([str(e.get("fin", ""))[:16].replace("T", " "), str(e.get("modo", "")), str(e.get("codigo", "")),
                      str(estados.count("actualizado")), str(estados.count("fallo")),
                      "sí" if e.get("reinicio") else "no", ", ".join(errores)])
    ctx.decir(tabla(["Fin (UTC)", "Modo", "Código", "Actualizados", "Fallos", "Reinicio", "Fuentes con error"],
                    filas, [16, 10, 6, 12, 6, 8, 30]))
    return 0


def _config(ctx: Contexto, config: dict) -> int:
    ruta = ctx.rutas.config
    ctx.decir(f"Configuración: {ruta}" + ("" if ruta.exists() else " (no existe: se usan los valores por defecto)"))
    ctx.decir(json.dumps(config, indent=2, ensure_ascii=False))
    ctx.decir(f"\nPara cambiarla: sudoedit {ruta}" if ruta.exists() else
              "\nSe crea con: sudo aldia instalar")
    return 0


def _informe(ctx: Contexto, config: dict, ruta: Optional[Path]) -> int:
    destino = ruta or Path.cwd() / f"informe-aldia-{date.today().isoformat()}.html"
    try:
        guardado = informe.guardar(ctx, config, destino)
    except (informe.ErrorInforme, OSError) as e:
        ctx.decir(f"No se pudo guardar el informe: {e}")
        return 2
    ctx.decir(f"Informe guardado en {guardado}")
    return 0


def _vulnerabilidades(ctx: Contexto) -> int:
    try:
        resultado = vulnerabilidades.analizar(ctx)
    except ErrorRed as e:
        ctx.decir(f"No se pudo comprobar (sin conexión): {e}")
        return 2
    vulnerabilidades.mostrar(ctx, resultado)
    return 0


def ejecutar_orden(args: argparse.Namespace, ctx: Contexto) -> int:
    config, avisos = cargar(ctx.rutas.config, ctx.es_root)
    for aviso in avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    orden = args.orden
    if orden == "revisar":
        return ejecucion.revisar(ctx, config)
    if orden == "actualizar":
        opciones = ejecucion.Opciones(args.simular, args.programado, args.forzar, args.solo)
        return ejecucion.actualizar(ctx, config, opciones)
    if orden == "vulnerabilidades":
        return _vulnerabilidades(ctx)
    if orden == "salud":
        salud.mostrar(ctx, *salud.comprobar(ctx))
        return 0
    if orden == "informe":
        return _informe(ctx, config, args.ruta)
    if orden == "historial":
        return _historial(ctx, args.n)
    if orden == "instalar":
        return instalacion.instalar(ctx, config)
    if orden == "desinstalar":
        return instalacion.desinstalar(ctx, args.todo)
    return _config(ctx, config)


def main(argv: Optional[List[str]] = None, ctx: Optional[Contexto] = None) -> int:
    parser = construir_parser()
    args = parser.parse_args(argv)
    if not args.orden:
        parser.print_help()
        return 2
    ctx = ctx or Contexto()
    if not getattr(args, "programado", False):
        actualizacion.iniciar(__version__, ruta=ctx.carpeta_cache() / "version.json")
    try:
        return ejecutar_orden(args, ctx)
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return 2
