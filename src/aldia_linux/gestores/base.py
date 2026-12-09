"""Lo común a todos los gestores de paquetes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar, Dict, FrozenSet, List, Sequence

from ..comando import Resultado

if TYPE_CHECKING:
    from ..contexto import Contexto

TIEMPO_CONSULTA = 600


@dataclass(frozen=True)
class Pendiente:
    """Una actualización disponible."""

    fuente: str
    nombre: str
    actual: str = ""
    disponible: str = ""
    seguridad: bool = False
    origen: str = ""
    clave: str = ""  # lo que se pasa al gestor, si no es el nombre (p. ej. el DeviceId de fwupd)

    @property
    def id(self) -> str:
        return self.clave or self.nombre

    @property
    def instalada(self) -> str:
        """Versión instalada para mostrar. Solo apt distingue los paquetes nuevos."""
        if self.actual:
            return self.actual
        return "(nuevo)" if self.fuente == "apt" else "-"


class ErrorGestor(Exception):
    """El gestor no pudo consultar o no admite lo que se le pide."""


class Gestor:
    fuente: ClassVar[str] = ""
    titulo: ClassVar[str] = ""
    programa: ClassVar[str] = ""
    entorno: ClassVar[Dict[str, str]] = {}
    codigos_correctos: ClassVar[FrozenSet[int]] = frozenset({0})

    def __init__(self, ctx: "Contexto") -> None:
        self.ctx = ctx
        self.avisos: List[str] = []

    def disponible(self) -> bool:
        return self.ctx.existe(self.programa)

    def correr(self, argv: Sequence[str], timeout: float = TIEMPO_CONSULTA) -> Resultado:
        return self.ctx.ejecutar(list(argv), timeout=timeout, entorno_extra=self.entorno)

    def correcto(self, resultado: Resultado) -> bool:
        return not resultado.tiempo_agotado and resultado.codigo in self.codigos_correctos

    def refrescar(self) -> List[List[str]]:
        """Comandos que descargan la lista de versiones nuevas (necesitan root)."""
        return []

    def listar(self) -> List[Pendiente]:
        raise NotImplementedError

    def comandos(self, incluidos: Sequence[Pendiente], excluidos: Sequence[Pendiente]) -> List[List[str]]:
        """Comandos que actualizan `incluidos` sin tocar `excluidos`."""
        raise NotImplementedError

    def avisar(self, texto: str) -> None:
        if texto not in self.avisos:
            self.avisos.append(texto)

    def pide_reinicio(self, resultado: Resultado) -> bool:
        return False

    def repetir(self, resultado: Resultado) -> bool:
        """Si el comando hay que lanzarlo otra vez (p. ej. zypper se actualizó a sí mismo)."""
        return False

    # Estado de lo que sigue listado tras un comando correcto: lo normal es un fallo, pero el
    # firmware se queda pendiente hasta reiniciar.
    estado_si_sigue: ClassVar[str] = "fallo"

    def _fallo(self, resultado: Resultado) -> ErrorGestor:
        return ErrorGestor(f"{self.programa}: {resultado.resumen_error()}")
