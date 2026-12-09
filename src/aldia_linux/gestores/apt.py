"""APT (Debian, Ubuntu, Linux Mint y derivadas)."""

from __future__ import annotations

import re
from typing import List, Sequence

from .base import Gestor, Pendiente

# Inst libssl3 [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
_INST = re.compile(r"^Inst (?P<nombre>\S+) (?:\[(?P<actual>[^\]]*)\] )?"
                   r"\((?P<disponible>\S+)(?: (?P<origen>[^\[\)]*?))?(?: \[[^\]]*\])?\)")

OPCIONES = ["-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]


def es_de_seguridad(origen: str) -> bool:
    origen = origen.lower()
    return "-security" in origen or "debian-security" in origen


def parsear(texto: str) -> List[Pendiente]:
    pendientes = []
    for linea in texto.splitlines():
        m = _INST.match(linea.strip())
        if m:
            origen = (m.group("origen") or "").strip()
            pendientes.append(Pendiente("apt", m.group("nombre"), m.group("actual") or "",
                                        m.group("disponible"), es_de_seguridad(origen), origen))
    return pendientes


class Apt(Gestor):
    fuente = "apt"
    titulo = "APT"
    programa = "apt-get"
    # Sin preguntas: conserva los ficheros de configuración cambiados a mano y needrestart
    # solo lista los servicios que habría que reiniciar.
    entorno = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l", "APT_LISTCHANGES_FRONTEND": "none"}

    def refrescar(self) -> List[List[str]]:
        return [["apt-get", "-q", "update"]]

    def listar(self) -> List[Pendiente]:
        # Simulación: no necesita root ni toca nada.
        r = self.correr(["apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        if not excluidos:
            # Igual que «apt upgrade»: instala dependencias nuevas, nunca desinstala nada.
            return [["apt-get", *OPCIONES, "upgrade", "--with-new-pkgs"]]
        nombres = [p.nombre for p in incluidos if p.actual]
        # Si solo quedan paquetes nuevos, dependen de los excluidos: no hay nada que lanzar.
        return [["apt-get", *OPCIONES, "install", "--only-upgrade", *nombres]] if nombres else []
