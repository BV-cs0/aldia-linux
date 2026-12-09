"""Escritura de ficheros sin seguir enlaces simbólicos, y caché JSON con caducidad."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

_NO_SEGUIR = getattr(os, "O_NOFOLLOW", 0)


def crear_carpeta(ruta: Path, modo: int = 0o755) -> None:
    ruta.mkdir(mode=modo, parents=True, exist_ok=True)
    if not ruta.is_dir():
        raise OSError(f"{ruta} no es una carpeta")


def escribir(ruta: Path, texto: str, modo: int = 0o644, anadir: bool = False) -> None:
    """Escribe sin seguir enlaces simbólicos (un enlace plantado no redirige la escritura)."""
    crear_carpeta(ruta.parent)
    banderas = os.O_WRONLY | os.O_CREAT | _NO_SEGUIR | (os.O_APPEND if anadir else os.O_TRUNC)
    fd = os.open(ruta, banderas, modo)
    with open(fd, "a" if anadir else "w", encoding="utf-8", newline="\n") as f:
        f.write(texto)


class Cache:
    """Respuestas de internet guardadas en JSON. Cualquier fallo de disco se ignora."""

    def __init__(self, carpeta: Path) -> None:
        self.carpeta = carpeta

    def _ruta(self, clave: str) -> Path:
        return self.carpeta / (hashlib.sha256(clave.encode("utf-8")).hexdigest()[:32] + ".json")

    def leer(self, clave: str, max_segundos: float, ahora: datetime) -> Optional[Any]:
        datos = self.leer_con_fecha(clave)
        if datos is None or not 0 <= ahora.timestamp() - datos[0] < max_segundos:
            return None
        return datos[1]

    def leer_con_fecha(self, clave: str) -> Optional[tuple]:
        try:
            contenido = json.loads(self._ruta(clave).read_text(encoding="utf-8"))
            return float(contenido["t"]), contenido["datos"]
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def guardar(self, clave: str, datos: Any, ahora: datetime) -> None:
        try:
            crear_carpeta(self.carpeta, 0o755)
            escribir(self._ruta(clave), json.dumps({"t": ahora.timestamp(), "datos": datos}))
        except (OSError, TypeError, ValueError):
            pass
