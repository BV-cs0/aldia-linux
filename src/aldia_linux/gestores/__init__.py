"""Gestores de paquetes que Al Día sabe usar."""

from __future__ import annotations

from typing import TYPE_CHECKING, List

from .apt import Apt
from .base import ErrorGestor, Gestor, Pendiente
from .dnf import Dnf
from .otros import Firmware, Flatpak, Snap
from .pacman import Pacman
from .zypper import Zypper

if TYPE_CHECKING:
    from ..contexto import Contexto

TODOS = (Apt, Dnf, Pacman, Zypper, Flatpak, Snap, Firmware)

__all__ = ["Apt", "Dnf", "ErrorGestor", "Firmware", "Flatpak", "Gestor", "Pacman", "Pendiente", "Snap",
           "TODOS", "Zypper", "detectar"]


def detectar(ctx: "Contexto") -> List[Gestor]:
    """Los gestores instalados en este equipo, en el orden en que se actualizan."""
    return [g for g in (clase(ctx) for clase in TODOS) if g.disponible()]
