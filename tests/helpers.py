"""Utilidades de las pruebas: ningún test lanza programas reales ni sale a internet."""

import io
import unittest
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aldia_linux.comando import Resultado  # noqa: E402
from aldia_linux.contexto import Contexto, Rutas  # noqa: E402
from aldia_linux.red import ErrorRed  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
AHORA = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
UBUNTU = {"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04.1 LTS",
          "UBUNTU_CODENAME": "noble"}


def fixture(nombre: str) -> str:
    return (FIXTURES / nombre).read_text(encoding="utf-8")


def ok(salida: str = "", codigo: int = 0, error: str = "") -> Resultado:
    return Resultado(codigo, salida, error)


class EjecutorFalso:
    """Responde según el principio del comando. Una lista de respuestas se consume en orden."""

    def __init__(self, respuestas=None):
        self.respuestas = {tuple(k): (list(v) if isinstance(v, list) else v)
                           for k, v in (respuestas or {}).items()}
        self.llamadas = []

    def __call__(self, argv, timeout=600, entorno_extra=None):
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv), argv
        self.llamadas.append(list(argv))
        for prefijo in sorted(self.respuestas, key=len, reverse=True):
            if tuple(argv[:len(prefijo)]) == prefijo:
                respuesta = self.respuestas[prefijo]
                if isinstance(respuesta, list):
                    return respuesta.pop(0) if len(respuesta) > 1 else respuesta[0]
                return respuesta
        return Resultado(127, "", f"no simulado: {argv}")

    def lanzados(self, programa: str):
        return [c for c in self.llamadas if c[0] == programa]


class HttpFalso:
    def __init__(self, respuestas=None, fallar=False):
        self.respuestas = respuestas or {}
        self.fallar = fallar
        self.peticiones = []

    def __call__(self, url, datos=None, timeout=60):
        self.peticiones.append((url, json.loads(datos) if datos else None))
        if self.fallar:
            raise ErrorRed("sin conexión")
        for prefijo, cuerpo in self.respuestas.items():
            if url.startswith(prefijo):
                return json.dumps(cuerpo(url, datos) if callable(cuerpo) else cuerpo).encode("utf-8")
        raise ErrorRed(f"no simulado: {url}")


class Escenario:
    """Contexto de prueba sobre una carpeta temporal que hace de raíz del sistema."""

    def __init__(self, programas=(), respuestas=None, os_release=None, es_root=True, http=None):
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self._tmp.name)
        self.ejecutor = EjecutorFalso(respuestas)
        self.http = http or HttpFalso(fallar=True)
        self.salida = io.StringIO()
        programas = set(programas)
        self.ctx = Contexto(ejecutar=self.ejecutor, existe=lambda p: p in programas, http=self.http,
                            rutas=Rutas(self.raiz), es_root=es_root, ahora=lambda: AHORA, kernel="6.8.0-51-generic",
                            salida=self.salida, os_release=dict(UBUNTU if os_release is None else os_release))
        (self.raiz / "lib/modules/6.8.0-51-generic").mkdir(parents=True)

    @property
    def texto(self) -> str:
        return self.salida.getvalue()

    def cerrar(self):
        self._tmp.cleanup()


class Caso(unittest.TestCase):
    def escenario(self, **opciones) -> Escenario:
        e = Escenario(**opciones)
        self.addCleanup(e.cerrar)
        return e
