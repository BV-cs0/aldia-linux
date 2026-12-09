"""Todo lo que el programa necesita del exterior, en un solo objeto.

Las pruebas sustituyen aquí el ejecutor de comandos, la red, la hora y la carpeta raíz, así
que ninguna prueba lanza programas reales ni toca el sistema.
"""

from __future__ import annotations

import os
import platform
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, TextIO

from . import comando, red, sistema

_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class Rutas:
    raiz: Path = Path("/")

    @property
    def etc(self) -> Path:
        return self.raiz / "etc/aldia"

    @property
    def config(self) -> Path:
        return self.etc / "config.json"

    @property
    def datos(self) -> Path:
        return self.raiz / "var/lib/aldia"

    @property
    def historial(self) -> Path:
        return self.datos / "historial.jsonl"

    @property
    def logs(self) -> Path:
        return self.raiz / "var/log/aldia"

    @property
    def cache_sistema(self) -> Path:
        return self.raiz / "var/cache/aldia"

    @property
    def programa(self) -> Path:
        return self.raiz / "opt/aldia"

    @property
    def systemd(self) -> Path:
        return self.raiz / "etc/systemd/system"

    @property
    def enlace(self) -> Path:
        return self.raiz / "usr/local/bin/aldia"

    @property
    def cerrojo(self) -> Path:
        return self.raiz / "run/aldia.lock"


def _ahora() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Contexto:
    ejecutar: Callable[..., comando.Resultado] = comando.ejecutar
    existe: Callable[[str], bool] = comando.existe
    http: Callable[..., bytes] = red.obtener
    rutas: Rutas = field(default_factory=Rutas)
    es_root: bool = field(default_factory=sistema.es_root)
    ahora: Callable[[], datetime] = _ahora
    kernel: str = field(default_factory=platform.release)
    salida: TextIO = field(default_factory=lambda: sys.stdout)
    os_release: Optional[dict] = None

    def __post_init__(self) -> None:
        if self.os_release is None:
            self.os_release = sistema.leer_os_release(self.rutas.raiz)

    def carpeta_cache(self) -> Path:
        """Como root, la caché del sistema; si no, la del usuario. Root nunca escribe en un home."""
        if self.es_root:
            return self.rutas.cache_sistema
        base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        return Path(base) / "aldia"

    def decir(self, texto: str = "") -> None:
        """Escribe una línea sin caracteres de control, salvo los saltos de línea de las tablas."""
        print("\n".join(_CONTROL.sub(" ", linea) for linea in str(texto).split("\n")), file=self.salida)
