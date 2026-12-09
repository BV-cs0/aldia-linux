"""zypper (openSUSE Leap y Tumbleweed). Usa la salida XML, que no cambia entre versiones."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import List, Sequence, Tuple

from ..comando import Resultado
from .base import ErrorGestor, Gestor, Pendiente

# 100-103 son códigos informativos (hay parches, de seguridad, reiniciar, reiniciar zypper).
CODIGOS_INFORMATIVOS = frozenset({0, 100, 101, 102, 103})
CODIGO_REINICIAR = 102
CODIGO_REPETIR = 103  # zypper se actualizó a sí mismo: hay que lanzarlo otra vez
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_SIN_PREFIJO = re.compile(r"\d{4}-\d{4,}")
NO_INTERACTIVO = ["zypper", "--non-interactive"]


@dataclass(frozen=True)
class Parche:
    nombre: str
    severidad: str
    cves: Tuple[str, ...]


def _raiz_xml(texto: str) -> ET.Element:
    inicio = texto.find("<stream")
    if inicio < 0:
        inicio = texto.find("<?xml")
    try:
        return ET.fromstring(texto[max(inicio, 0):])
    except ET.ParseError as e:
        raise ErrorGestor(f"zypper devolvió un XML que no se entiende: {e}") from e


def parsear_actualizaciones(texto: str) -> List[Pendiente]:
    pendientes = []
    for u in _raiz_xml(texto).iter("update"):
        if u.get("kind", "package") != "package" or not u.get("name"):
            continue
        origen = u.find("source")
        pendientes.append(Pendiente("zypper", u.get("name", ""), u.get("edition-old", ""), u.get("edition", ""),
                                    False, origen.get("alias", "") if origen is not None else ""))
    return pendientes


def parsear_parches(texto: str) -> List[Parche]:
    parches = []
    for u in _raiz_xml(texto).iter("update"):
        if u.get("kind") != "patch":
            continue
        cves = []
        for issue in u.iter("issue"):
            if issue.get("type", "").lower() != "cve":
                continue
            ident = issue.get("id", "")
            if _SIN_PREFIJO.fullmatch(ident):
                ident = "CVE-" + ident
            if _CVE.fullmatch(ident) and ident not in cves:
                cves.append(ident)
        parches.append(Parche(u.get("name", ""), u.get("severity", ""), tuple(cves)))
    return parches


class Zypper(Gestor):
    fuente = "zypper"
    titulo = "zypper"
    programa = "zypper"
    codigos_correctos = CODIGOS_INFORMATIVOS

    @property
    def rolling(self) -> bool:
        """Tumbleweed y Slowroll se actualizan con «dup», no con «update»."""
        return (self.ctx.os_release or {}).get("ID", "") in ("opensuse-tumbleweed", "opensuse-slowroll")

    def refrescar(self) -> List[List[str]]:
        return [[*NO_INTERACTIVO, "refresh"]]

    def listar(self) -> List[Pendiente]:
        r = self.correr([*NO_INTERACTIVO, "--xmlout", "list-updates", *(["--dup"] if self.rolling else [])])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_actualizaciones(r.salida)

    def parches_de_seguridad(self) -> List[Parche]:
        r = self.correr([*NO_INTERACTIVO, "--xmlout", "list-patches", "--category", "security"])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_parches(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        if self.rolling:
            if excluidos:
                raise ErrorGestor("«zypper dup» no permite excluir paquetes; bloquéalos con "
                                  "«sudo zypper addlock <paquete>» y quítalos de «excluir»")
            return [[*NO_INTERACTIVO, "dup", "--auto-agree-with-licenses"]]
        nombres = [p.nombre for p in incluidos] if excluidos else []
        return [[*NO_INTERACTIVO, "update", "--auto-agree-with-licenses", *nombres]]

    def pide_reinicio(self, resultado: Resultado) -> bool:
        return resultado.codigo == CODIGO_REINICIAR

    def repetir(self, resultado: Resultado) -> bool:
        return resultado.codigo == CODIGO_REPETIR
