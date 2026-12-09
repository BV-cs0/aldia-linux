"""Historial de ejecuciones (una línea JSON por ejecución) y logs de cada gestor."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional

from .contexto import Rutas
from .ficheros import crear_carpeta, escribir

CODIGOS_COMPLETADOS = (0, 1)


def anotar(rutas: Rutas, entrada: dict) -> None:
    crear_carpeta(rutas.datos, 0o755)
    escribir(rutas.historial, json.dumps(entrada, ensure_ascii=False) + "\n", modo=0o644, anadir=True)


def leer(rutas: Rutas, n: Optional[int] = None) -> List[dict]:
    """Últimas n ejecuciones, de la más antigua a la más reciente. Ignora líneas dañadas."""
    try:
        lineas = rutas.historial.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    entradas = []
    for linea in lineas:
        try:
            entrada = json.loads(linea)
        except ValueError:
            continue
        if isinstance(entrada, dict):
            entradas.append(entrada)
    return entradas[-n:] if n else entradas


def _fecha(texto: object) -> Optional[datetime]:
    try:
        fecha = datetime.fromisoformat(str(texto))
    except ValueError:
        return None
    return fecha if fecha.tzinfo else None


def cuenta_para_la_regla(entrada: dict) -> bool:
    """Solo cuentan las ejecuciones programadas de todas las fuentes que pudieron consultar todo.

    Una ejecución sin red o con un gestor bloqueado no cuenta, para que el temporizador lo
    vuelva a intentar a la hora siguiente; una manual o con --solo tampoco.
    """
    return (entrada.get("codigo") in CODIGOS_COMPLETADOS and entrada.get("modo") == "programado"
            and not entrada.get("solo") and entrada.get("completada", True) is not False)


def ultima_completada(rutas: Rutas) -> Optional[datetime]:
    """Fin de la última ejecución programada completa (código 0 o 1)."""
    for entrada in reversed(leer(rutas)):
        if cuenta_para_la_regla(entrada):
            fecha = _fecha(entrada.get("fin"))
            if fecha:
                return fecha
    return None


def escribir_log(rutas: Rutas, nombre: str, texto: str) -> Path:
    crear_carpeta(rutas.logs, 0o750)
    ruta = rutas.logs / nombre
    escribir(ruta, texto, modo=0o640, anadir=True)
    return ruta


def rotar_logs(rutas: Rutas, dias: int, ahora: datetime) -> int:
    """Borra los logs con más de `dias` días. Devuelve cuántos borró."""
    limite = (ahora - timedelta(days=dias)).timestamp()
    borrados = 0
    try:
        ficheros = list(os.scandir(rutas.logs))
    except OSError:
        return 0
    for f in ficheros:
        try:
            if f.is_file(follow_symlinks=False) and f.stat(follow_symlinks=False).st_mtime < limite:
                os.unlink(f.path)
                borrados += 1
        except OSError:
            continue
    return borrados
