"""pacman (Arch Linux, Manjaro, EndeavourOS)."""

from __future__ import annotations

import re
from typing import List, Sequence, Tuple

from .base import Gestor, Pendiente

CODIGO_SIN_ACTUALIZACIONES = 2  # checkupdates
_LINEA = re.compile(r"^(?P<nombre>\S+) (?P<actual>\S+) -> (?P<disponible>\S+)(?P<resto>.*)$")


def parsear(texto: str) -> List[Pendiente]:
    pendientes = []
    for linea in texto.splitlines():
        m = _LINEA.match(linea.strip())
        if m and "[ignored]" not in m.group("resto"):
            pendientes.append(Pendiente("pacman", m.group("nombre"), m.group("actual"), m.group("disponible")))
    return pendientes


def _rpmvercmp(uno: str, dos: str) -> int:
    """Comparación de versiones de libalpm (la misma que usa «vercmp»)."""
    if uno == dos:
        return 0
    i = j = 0
    fin1 = fin2 = 0  # final del segmento anterior, para medir los separadores
    while i < len(uno) and j < len(dos):
        while i < len(uno) and not uno[i].isalnum():
            i += 1
        while j < len(dos) and not dos[j].isalnum():
            j += 1
        if i >= len(uno) or j >= len(dos):
            break
        if (i - fin1) != (j - fin2):
            return -1 if (i - fin1) < (j - fin2) else 1
        ini1, ini2 = i, j
        numerico = uno[i].isdigit()
        es_tipo = str.isdigit if numerico else str.isalpha
        while i < len(uno) and es_tipo(uno[i]):
            i += 1
        while j < len(dos) and es_tipo(dos[j]):
            j += 1
        trozo1, trozo2 = uno[ini1:i], dos[ini2:j]
        fin1, fin2 = i, j
        if not trozo2:
            return 1 if numerico else -1
        if numerico:
            trozo1, trozo2 = trozo1.lstrip("0"), trozo2.lstrip("0")
            if len(trozo1) != len(trozo2):
                return 1 if len(trozo1) > len(trozo2) else -1
        if trozo1 != trozo2:
            return 1 if trozo1 > trozo2 else -1
    resto1, resto2 = uno[i:], dos[j:]
    if not resto1 and not resto2:
        return 0
    if (not resto1 and not resto2[:1].isalpha()) or resto1[:1].isalpha():
        return -1
    return 1


def _evr(version: str) -> Tuple[str, str, str]:
    epoca, dos_puntos, resto = version.partition(":")
    if not dos_puntos or not epoca.isdigit():
        epoca, resto = "0", version
    ver, guion, rel = resto.rpartition("-")
    return (epoca, ver, rel) if guion else (epoca, resto, "")


def vercmp(a: str, b: str) -> int:
    """-1, 0 o 1, como el programa «vercmp» de pacman."""
    if a == b:
        return 0
    epoca1, ver1, rel1 = _evr(a)
    epoca2, ver2, rel2 = _evr(b)
    resultado = _rpmvercmp(epoca1, epoca2) or _rpmvercmp(ver1, ver2)
    if resultado == 0 and rel1 and rel2:
        resultado = _rpmvercmp(rel1, rel2)
    return resultado


class Pacman(Gestor):
    fuente = "pacman"
    titulo = "pacman"
    programa = "pacman"

    def listar(self) -> List[Pendiente]:
        if self.ctx.existe("checkupdates"):
            # checkupdates usa una copia temporal de la base de datos: no deja el sistema a medias.
            r = self.correr(["checkupdates"])
            if r.codigo == CODIGO_SIN_ACTUALIZACIONES and not r.tiempo_agotado:
                return []
            if not self.correcto(r):
                raise self._fallo(r)
            return parsear(r.salida)
        self.avisar("sin checkupdates (paquete pacman-contrib) la lista puede estar desfasada")
        r = self.correr(["pacman", "-Qu"])
        if r.codigo == 1 and not r.salida.strip():
            return []
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        ignorar = ["--ignore", ",".join(p.nombre for p in excluidos)] if excluidos else []
        return [["pacman", "-Syu", "--noconfirm", *ignorar]]

    def instalados(self) -> dict:
        r = self.correr(["pacman", "-Q"])
        if not self.correcto(r):
            raise self._fallo(r)
        paquetes = {}
        for linea in r.salida.splitlines():
            partes = linea.split()
            if len(partes) == 2:
                paquetes[partes[0]] = partes[1]
        return paquetes
