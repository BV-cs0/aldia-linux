"""Tablas legibles en una terminal estrecha y textos en plural."""

from __future__ import annotations

import re
from typing import Sequence

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def limpiar(texto: object) -> str:
    """Quita los caracteres de control: un nombre de paquete o de proceso no puede manejar la terminal."""
    return _CONTROL.sub(" ", str(texto))


def truncar(texto: str, ancho: int) -> str:
    texto = " ".join(limpiar(texto).split())
    return texto if len(texto) <= ancho else texto[: max(ancho - 1, 0)] + "…"


def tabla(cabeceras: Sequence[str], filas: Sequence[Sequence[str]], maximos: Sequence[int]) -> str:
    """Columnas de ancho fijo; los textos largos se cortan con «…»."""
    filas = [[truncar(c, m) for c, m in zip(fila, maximos)] for fila in filas]
    anchos = [max([len(c)] + [len(f[i]) for f in filas]) for i, c in enumerate(cabeceras)]
    lineas = ["  ".join(c.ljust(a) for c, a in zip(cabeceras, anchos)).rstrip(),
              "  ".join("-" * a for a in anchos)]
    lineas += ["  ".join(c.ljust(a) for c, a in zip(f, anchos)).rstrip() for f in filas]
    return "\n".join(lineas)


def plural(n: int, singular: str, plural_: str) -> str:
    return f"{n} {singular if n == 1 else plural_}"
