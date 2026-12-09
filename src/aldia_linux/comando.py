"""Única puerta para lanzar programas externos.

Al Día se ejecuta como root, así que cada programa se lanza:

- con una lista de argumentos, nunca a través de un shell;
- con su ruta absoluta, buscada solo en las carpetas del sistema (no en el PATH de quien llama);
- con la entrada estándar cerrada, para que nada se quede esperando una respuesta;
- con un entorno mínimo e idioma C, para que la salida sea estable y se pueda analizar;
- con un tiempo límite: al agotarse se termina el grupo de procesos completo.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

PATH_SEGURO = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ESPERA_AL_TERMINAR = 30
CODIGO_NO_ENCONTRADO = 127
CODIGO_NO_EJECUTABLE = 126
CODIGO_TIEMPO_AGOTADO = 124

# Nombres de paquetes, aplicaciones e identificadores que se pasan a los gestores. Empiezan por
# letra o número (así nunca parecen una opción como «--algo») y no llevan espacios ni comillas.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_NOMBRE_VALIDO = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,199}")


class ErrorComando(ValueError):
    """Argumentos que no se pueden pasar a un programa."""


@dataclass(frozen=True)
class Resultado:
    codigo: int
    salida: str = ""
    error: str = ""
    tiempo_agotado: bool = False

    @property
    def ok(self) -> bool:
        return self.codigo == 0 and not self.tiempo_agotado

    def resumen_error(self) -> str:
        """Primera línea útil de la salida de error, para mostrarla al usuario."""
        if self.tiempo_agotado:
            return "se agotó el tiempo límite"
        lineas = [_CONTROL.sub(" ", l).strip() for l in (self.error + "\n" + self.salida).splitlines()]
        lineas = [l for l in lineas if l]
        errores = [l for l in lineas if l.startswith(("E:", "Error", "error:", "ERROR"))]
        if errores or lineas:
            return (errores or lineas)[0][:300]
        return f"terminó con el código {self.codigo}"


def nombre_valido(nombre: str) -> bool:
    return isinstance(nombre, str) and _NOMBRE_VALIDO.fullmatch(nombre) is not None


def validar_argumentos(argv: Sequence[str]) -> list:
    if isinstance(argv, (str, bytes)) or not argv:
        raise ErrorComando("los argumentos deben ser una lista no vacía")
    lista = list(argv)
    for argumento in lista:
        if not isinstance(argumento, str) or "\x00" in argumento:
            raise ErrorComando(f"argumento no válido: {argumento!r}")
    return lista


def resolver(programa: str) -> Optional[str]:
    """Ruta absoluta del programa dentro de las carpetas del sistema, o None."""
    if "/" in programa:
        return programa if os.path.isabs(programa) and os.access(programa, os.X_OK) else None
    return shutil.which(programa, path=PATH_SEGURO)


def existe(programa: str) -> bool:
    return resolver(programa) is not None


def entorno(extra: Optional[Mapping[str, str]] = None) -> dict:
    es_root = hasattr(os, "geteuid") and os.geteuid() == 0
    base = {"PATH": PATH_SEGURO, "LC_ALL": "C", "LANG": "C", "LANGUAGE": "C", "TERM": "dumb",
            "HOME": "/root" if es_root else os.environ.get("HOME", "/")}
    base.update(extra or {})
    return base


def mostrar(argv: Sequence[str]) -> str:
    """El comando tal como se escribiría en una terminal."""
    return " ".join(shlex.quote(a) for a in argv)


def _texto(datos: Optional[bytes]) -> str:
    return datos.decode("utf-8", "replace") if datos else ""


def _terminar_grupo(proceso: subprocess.Popen) -> None:
    """Termina el programa y los que haya lanzado (p. ej. dpkg bajo apt-get)."""
    if not hasattr(os, "killpg"):
        proceso.kill()
        return
    for senal in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proceso.pid, senal)
        except ProcessLookupError:
            return
        try:
            proceso.wait(timeout=ESPERA_AL_TERMINAR)
            return
        except subprocess.TimeoutExpired:
            continue


def _esperar(proceso: subprocess.Popen, programa: str, timeout: float) -> tuple:
    """Espera al programa. Con Ctrl+C no se corta: dejar a medias dpkg o rpm rompe el sistema."""
    limite = time.monotonic() + timeout
    while True:
        try:
            return proceso.communicate(timeout=max(limite - time.monotonic(), 0))
        except KeyboardInterrupt:
            if proceso.poll() is not None:
                raise
            print(f"\nEsperando a que {programa} termine para no dejar el sistema a medias…", file=sys.stderr)
            try:
                return proceso.communicate(timeout=max(limite - time.monotonic(), 0))
            except KeyboardInterrupt:
                print(f"Al Día se cierra; {programa} sigue en marcha.", file=sys.stderr)
                raise


def ejecutar(argv: Sequence[str], timeout: float = 600,
             entorno_extra: Optional[Mapping[str, str]] = None) -> Resultado:
    """Ejecuta el programa y devuelve su código y su salida. Nunca usa un shell."""
    lista = validar_argumentos(argv)
    ruta = resolver(lista[0])
    if ruta is None:
        return Resultado(CODIGO_NO_ENCONTRADO, "", f"No se encontró el programa {lista[0]}")
    try:
        proceso = subprocess.Popen([ruta, *lista[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=entorno(entorno_extra), shell=False,
                                   start_new_session=hasattr(os, "setsid"))
    except OSError as e:
        return Resultado(CODIGO_NO_EJECUTABLE, "", f"No se pudo ejecutar {lista[0]}: {e.strerror or e}")
    try:
        salida, error = _esperar(proceso, lista[0], timeout)
    except subprocess.TimeoutExpired:
        _terminar_grupo(proceso)
        try:
            salida, error = proceso.communicate(timeout=ESPERA_AL_TERMINAR)
        except subprocess.TimeoutExpired:
            # Un proceso que salió del grupo (p. ej. un demonio) sigue con la tubería abierta:
            # no se le espera más.
            for tuberia in (proceso.stdout, proceso.stderr):
                if tuberia:
                    tuberia.close()
            salida, error = b"", b""
        return Resultado(CODIGO_TIEMPO_AGOTADO, _texto(salida), _texto(error), tiempo_agotado=True)
    return Resultado(proceso.returncode, _texto(salida), _texto(error))
