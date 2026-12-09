"""DNF (Fedora, RHEL, AlmaLinux, Rocky Linux). Admite la salida de dnf 4 y dnf 5."""

from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

from .base import ErrorGestor, Gestor, Pendiente

CODIGO_HAY_ACTUALIZACIONES = 100
# openssl-libs-1:3.0.7-28.fc39.x86_64  ->  openssl-libs
_NEVRA = re.compile(r"(?P<nombre>\S+)-(?:\d+:)?[^-\s]+-[^-\s]+\.[A-Za-z0-9_]+")
_SEVERIDADES = ("Critical", "Important", "Moderate", "Low")


def nombre_de_nevra(nevra: str) -> str:
    m = _NEVRA.fullmatch(nevra)
    return m.group("nombre") if m else ""


def parsear_check_update(texto: str) -> List[Pendiente]:
    pendientes = []
    trozos: List[str] = []
    for linea in texto.splitlines():
        if linea.lower().startswith("obsoleting"):
            break  # lo que sigue son paquetes sustituidos, ya incluidos arriba
        if linea.startswith("Security:"):
            continue
        tokens = linea.split()
        if not tokens:
            trozos = []
            continue
        trozos.extend(tokens)  # los nombres largos parten la fila en dos líneas
        if len(trozos) < 3:
            continue
        if len(trozos) == 3 and "." in trozos[0]:
            nombre = trozos[0].rsplit(".", 1)[0]
            pendientes.append(Pendiente("dnf", nombre, "", trozos[1], False, trozos[2]))
        trozos = []
    return pendientes


def parsear_avisos(texto: str) -> Dict[str, List[Tuple[str, str]]]:
    """{paquete: [(CVE o aviso, severidad)]} de «dnf updateinfo list --security --with-cve»."""
    avisos: Dict[str, List[Tuple[str, str]]] = {}
    for linea in texto.splitlines():
        tokens = linea.split()
        if len(tokens) < 3:
            continue
        severidad = ""
        for token in tokens[1:]:
            base = token.split("/")[0]
            if base in _SEVERIDADES:
                severidad = base
                break
        nombre = next((n for n in (nombre_de_nevra(t) for t in reversed(tokens)) if n), "")
        if nombre:
            avisos.setdefault(nombre, []).append((tokens[0], severidad))
    return avisos


class Dnf(Gestor):
    fuente = "dnf"
    titulo = "DNF"
    programa = "dnf"

    def refrescar(self) -> List[List[str]]:
        return [["dnf", "-q", "makecache", "--refresh"]]

    def avisos_de_seguridad(self) -> Dict[str, List[Tuple[str, str]]]:
        r = self.correr(["dnf", "-q", "updateinfo", "list", "--security", "--with-cve"])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_avisos(r.salida)

    def listar(self) -> List[Pendiente]:
        r = self.correr(["dnf", "-q", "check-update"])
        if r.tiempo_agotado or r.codigo not in (0, CODIGO_HAY_ACTUALIZACIONES):
            raise self._fallo(r)
        pendientes = parsear_check_update(r.salida)
        try:
            seguridad = self.avisos_de_seguridad()
        except ErrorGestor:
            self.avisar("no se pudo saber cuáles son de seguridad (dnf updateinfo)")
            return pendientes
        return [Pendiente(p.fuente, p.nombre, p.actual, p.disponible, p.nombre in seguridad, p.origen)
                for p in pendientes]

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        return [["dnf", "-y", "upgrade", *[f"--exclude={p.nombre}" for p in excluidos]]]
