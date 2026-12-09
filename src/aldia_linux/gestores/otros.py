"""Flatpak, Snap y firmware (fwupd)."""

from __future__ import annotations

import json
import re
from typing import List, Sequence

from ..comando import Resultado, nombre_valido
from .base import ErrorGestor, Gestor, Pendiente

_DEVICE_ID = re.compile(r"[0-9a-f]{40}")


def parsear_flatpak(texto: str) -> List[Pendiente]:
    pendientes = []
    for linea in texto.splitlines():
        columnas = linea.split("\t")
        app = columnas[0].strip()
        if not app or app.startswith("Application") or " " in app:
            continue  # cabecera o línea que no es una aplicación
        version = columnas[1].strip() if len(columnas) > 1 else ""
        rama = columnas[2].strip() if len(columnas) > 2 else ""
        origen = columnas[3].strip() if len(columnas) > 3 else ""
        pendientes.append(Pendiente("flatpak", app, "", version or rama, False, origen))
    return pendientes


class Flatpak(Gestor):
    fuente = "flatpak"
    titulo = "Flatpak"
    programa = "flatpak"
    BASE = ["flatpak", "update", "-y", "--noninteractive", "--system"]

    def listar(self) -> List[Pendiente]:
        # Solo la instalación del sistema: las de cada usuario viven en su carpeta personal.
        r = self.correr(["flatpak", "remote-ls", "--updates", "--system",
                         "--columns=application,version,branch,origin"])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_flatpak(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        return [[*self.BASE, *([p.nombre for p in incluidos] if excluidos else [])]]


def parsear_snap(texto: str) -> List[Pendiente]:
    pendientes = []
    for linea in texto.splitlines():
        tokens = linea.split()
        if len(tokens) < 3 or not tokens[2].isdigit() or not nombre_valido(tokens[0]):
            continue  # cabecera, «All snaps up to date.» o línea que no es un snap
        editor = tokens[4] if len(tokens) > 4 else ""
        pendientes.append(Pendiente("snap", tokens[0], "", tokens[1], False, editor))
    return pendientes


class Snap(Gestor):
    fuente = "snap"
    titulo = "Snap"
    programa = "snap"

    def listar(self) -> List[Pendiente]:
        r = self.correr(["snap", "refresh", "--list"])
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_snap(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        return [["snap", "refresh", *([p.nombre for p in incluidos] if excluidos else [])]]


def parsear_fwupd(texto: str) -> List[Pendiente]:
    try:
        datos = json.loads(texto)
    except ValueError as e:
        raise ErrorGestor("fwupdmgr devolvió una respuesta que no se entiende") from e
    pendientes = []
    for d in datos.get("Devices", []) if isinstance(datos, dict) else []:
        if not isinstance(d, dict):
            continue
        versiones = [r.get("Version", "") for r in d.get("Releases", []) if isinstance(r, dict)]
        ident = str(d.get("DeviceId", ""))
        if not versiones or not _DEVICE_ID.fullmatch(ident):
            continue
        pendientes.append(Pendiente("firmware", str(d.get("Name", ident)), str(d.get("Version", "")),
                                    str(versiones[0]), False, str(d.get("Vendor", "")), ident))
    return pendientes


class Firmware(Gestor):
    fuente = "firmware"
    titulo = "Firmware (fwupd)"
    programa = "fwupdmgr"
    codigos_correctos = frozenset({0, 2})  # 2 = no había nada que hacer
    estado_si_sigue = "pendiente-reinicio"  # muchas actualizaciones se aplican al arrancar
    BASE = ["fwupdmgr", "update", "--assume-yes", "--no-reboot-check", "--no-unreported-check"]

    def refrescar(self) -> List[List[str]]:
        return [["fwupdmgr", "refresh"]]

    def listar(self) -> List[Pendiente]:
        r = self.correr(["fwupdmgr", "get-updates", "--json"])
        if r.codigo == 2 and not r.tiempo_agotado and not r.salida.strip().startswith("{"):
            return []
        if not self.correcto(r):
            raise self._fallo(r)
        return parsear_fwupd(r.salida)

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        if not excluidos:
            return [list(self.BASE)]
        return [[*self.BASE, p.clave] for p in incluidos]

    def pide_reinicio(self, resultado: Resultado) -> bool:
        return "reboot" in (resultado.salida + resultado.error).lower()
