"""Configuración en /etc/aldia/config.json, con valores por defecto y validación."""

from __future__ import annotations

import copy
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, List, Tuple

from .comando import nombre_valido
from .sistema import problema_de_seguridad_en_ruta

FUENTES = ("apt", "dnf", "pacman", "zypper", "flatpak", "snap", "firmware")

PREDETERMINADA: dict = {
    "fuentes": {"apt": True, "dnf": True, "pacman": True, "zypper": True,
                "flatpak": True, "snap": True, "firmware": False},
    "excluir": [],
    "pacman": {"automatico": False},
    "instantanea": True,
    "bateriaMinima": 50,
    "horaDiaria": "12:00",
    "timeoutMinutos": 60,
    "vulnerabilidades": {"activado": True},
    "diasLogs": 60,
}

_RANGOS = {"bateriaMinima": (0, 100), "timeoutMinutos": (1, 1440), "diasLogs": (1, 3650)}
_HORA = re.compile(r"([01]\d|2[0-3]):[0-5]\d")


def _validar(clave: str, valor: Any, defecto: Any, avisos: List[str], prefijo: str = "") -> Any:
    nombre = prefijo + clave
    if isinstance(defecto, dict):
        if not isinstance(valor, dict):
            avisos.append(f"«{nombre}» debe ser un objeto; se usa el valor por defecto")
            return copy.deepcopy(defecto)
        return _mezclar(valor, defecto, avisos, nombre + ".")
    if isinstance(defecto, bool):
        if isinstance(valor, bool):
            return valor
    elif isinstance(defecto, int):
        minimo, maximo = _RANGOS.get(clave, (0, 10 ** 6))
        if isinstance(valor, int) and not isinstance(valor, bool) and minimo <= valor <= maximo:
            return valor
    elif clave == "horaDiaria":
        if isinstance(valor, str) and _HORA.fullmatch(valor):
            return valor
    elif clave == "excluir":
        if isinstance(valor, list):
            buenos = [v for v in valor if nombre_valido(v)]
            if len(buenos) != len(valor):
                avisos.append("«excluir» tiene nombres no válidos, que se ignoran")
            return buenos
    avisos.append(f"valor no válido en «{nombre}»; se usa el valor por defecto")
    return copy.deepcopy(defecto)


def _mezclar(datos: dict, defecto: dict, avisos: List[str], prefijo: str = "") -> dict:
    resultado = {}
    for clave, valor_defecto in defecto.items():
        if clave in datos:
            resultado[clave] = _validar(clave, datos[clave], valor_defecto, avisos, prefijo)
        else:
            resultado[clave] = copy.deepcopy(valor_defecto)
    for clave in datos:
        if clave not in defecto:
            avisos.append(f"clave desconocida «{prefijo}{clave}», se ignora")
    return resultado


def problema_de_permisos(ruta: Path) -> str:
    """Como root, la configuración solo vale si nadie más que root puede cambiarla."""
    if not hasattr(os, "geteuid"):
        return ""
    info = os.lstat(ruta)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return "no es un fichero normal"
    if info.st_uid != 0 or info.st_mode & 0o022 or problema_de_seguridad_en_ruta(ruta.parent):
        return "otros usuarios pueden modificarla"
    return ""


def cargar(ruta: Path, es_root: bool) -> Tuple[dict, List[str]]:
    """Devuelve (configuración completa, avisos). Nunca falla: ante un problema, valores por defecto."""
    avisos: List[str] = []
    try:
        if es_root:
            problema = problema_de_permisos(ruta)
            if problema:
                avisos.append(f"Se ignora {ruta}: {problema}. Corrígelo con: sudo chown root:root {ruta} "
                              f"&& sudo chmod 644 {ruta}")
                return copy.deepcopy(PREDETERMINADA), avisos
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(PREDETERMINADA), avisos
    except (OSError, ValueError) as e:
        avisos.append(f"No se pudo leer {ruta} ({e}); se usan los valores por defecto")
        return copy.deepcopy(PREDETERMINADA), avisos
    if not isinstance(datos, dict):
        avisos.append(f"{ruta} no contiene un objeto JSON; se usan los valores por defecto")
        return copy.deepcopy(PREDETERMINADA), avisos
    return _mezclar(datos, PREDETERMINADA, avisos), avisos


def texto_predeterminado() -> str:
    return json.dumps(PREDETERMINADA, indent=2, ensure_ascii=False) + "\n"
