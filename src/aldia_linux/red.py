"""Única función que habla con internet: solo HTTPS, con tiempo y tamaño límite."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable, Optional

from . import __version__

TIEMPO_LIMITE = 60
TAMANO_MAXIMO = 32 * 1024 * 1024
AGENTE = f"aldia-linux/{__version__}"


class ErrorRed(Exception):
    """No se pudo obtener la respuesta."""


class _SoloHttps(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not newurl.startswith("https://"):
            raise ErrorRed(f"redirección no segura a {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_ABRIDOR = urllib.request.build_opener(_SoloHttps())


def obtener(url: str, datos: Optional[bytes] = None, timeout: float = TIEMPO_LIMITE) -> bytes:
    if not url.startswith("https://"):
        raise ErrorRed(f"solo se permiten direcciones https: {url}")
    cabeceras = {"User-Agent": AGENTE, "Accept": "application/json"}
    if datos is not None:
        cabeceras["Content-Type"] = "application/json"
    peticion = urllib.request.Request(url, data=datos, headers=cabeceras)
    try:
        with _ABRIDOR.open(peticion, timeout=timeout) as respuesta:
            cuerpo = respuesta.read(TAMANO_MAXIMO + 1)
    except ErrorRed:
        raise
    except Exception as e:  # URLError, HTTPError, timeout, SSL…
        raise ErrorRed(str(e)) from e
    if len(cuerpo) > TAMANO_MAXIMO:
        raise ErrorRed(f"respuesta demasiado grande de {url}")
    return cuerpo


def obtener_json(http: Callable[..., bytes], url: str, cuerpo: Any = None) -> Any:
    datos = None if cuerpo is None else json.dumps(cuerpo).encode("utf-8")
    try:
        return json.loads(http(url, datos))
    except (ValueError, RecursionError) as e:
        raise ErrorRed(f"respuesta no válida de {url}") from e
