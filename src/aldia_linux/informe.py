"""Informe del equipo en HTML, sin datos que identifiquen a la persona o al equipo.

Incluye la distribución, el kernel, el modelo, la CPU y la memoria, lo pendiente, la salud,
los fallos de seguridad y las diez últimas ejecuciones. Omite el nombre del equipo, los usuarios,
las direcciones IP y MAC y los números de serie.
"""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__, ejecucion, gestores, registro, salud, sistema, vulnerabilidades
from .contexto import Contexto
from .ficheros import escribir

ESTILO = """body{font-family:system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em;color:#1d1d1f}
h1{font-size:1.6em}h2{font-size:1.2em;margin-top:1.6em;border-bottom:1px solid #ddd}
table{border-collapse:collapse;width:100%;margin:.5em 0}th,td{text-align:left;padding:4px 8px;
border-bottom:1px solid #eee;vertical-align:top}th{background:#f5f5f7}
.bien{color:#1a7f37}.aviso{color:#9a6700}.mal{color:#cf222e}.desconocido{color:#57606a}
@media print{body{margin:0}}"""


class ErrorInforme(Exception):
    """No se puede escribir el informe donde se ha pedido."""


def _e(texto: object) -> str:
    return html.escape(str(texto), quote=True)


def _tabla(cabeceras: Sequence[str], filas: Sequence[Sequence[str]], clases: Optional[List[str]] = None) -> str:
    cuerpo = "".join(
        "<tr" + (f' class="{_e(clases[i])}"' if clases else "") + ">" + "".join(f"<td>{_e(c)}</td>" for c in f) + "</tr>"
        for i, f in enumerate(filas))
    return "<table><tr>" + "".join(f"<th>{_e(c)}</th>" for c in cabeceras) + "</tr>" + cuerpo + "</table>"


def _leer(ruta: Path) -> str:
    try:
        return ruta.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def datos_equipo(ctx: Contexto) -> List[List[str]]:
    raiz = ctx.rutas.raiz
    dmi = raiz / "sys/class/dmi/id"
    modelo = " ".join(x for x in (_leer(dmi / "sys_vendor"), _leer(dmi / "product_name")) if x)
    cpu = next((linea.split(":", 1)[1].strip() for linea in _leer(raiz / "proc/cpuinfo").splitlines()
                if linea.startswith("model name")), "")
    memoria = next((linea.split()[1] for linea in _leer(raiz / "proc/meminfo").splitlines()
                    if linea.startswith("MemTotal:")), "")
    filas = [["Sistema", sistema.nombre_distro(ctx.os_release or {})], ["Kernel", ctx.kernel],
             ["Modelo", modelo or "desconocido"], ["Procesador", cpu or "desconocido"]]
    if memoria.isdigit():
        filas.append(["Memoria", f"{int(memoria) / 1024 / 1024:.1f} GB"])
    return filas


def _seccion_pendiente(ctx: Contexto, config: dict) -> str:
    partes = []
    for g in gestores.detectar(ctx):
        plan = ejecucion.preparar(g, config, refrescar=False)
        if plan.error:
            # El error del gestor puede llevar direcciones de repositorios privados: no se copia.
            partes.append(f"<p><b>{_e(g.titulo)}</b>: no se pudo consultar.</p>")
        elif not plan.pendientes:
            partes.append(f"<p><b>{_e(g.titulo)}</b>: todo al día.</p>")
        else:
            filas = [[p.nombre, p.instalada, p.disponible, "seguridad" if p.seguridad else ""]
                     for p in plan.pendientes]
            partes.append(f"<h3>{_e(g.titulo)} ({len(filas)})</h3>"
                          + _tabla(["Paquete", "Instalada", "Disponible", ""], filas))
    return "".join(partes) or "<p>No se encontró ningún gestor de paquetes compatible.</p>"


def _seccion_historial(ctx: Contexto) -> str:
    filas = []
    for e in reversed(registro.leer(ctx.rutas, 10)):
        estados = [el.get("estado") for el in e.get("elementos", [])]
        filas.append([str(e.get("fin", ""))[:16].replace("T", " "), e.get("modo", ""),
                      str(estados.count("actualizado")), str(estados.count("fallo")),
                      "sí" if e.get("reinicio") else "no"])
    if not filas:
        return "<p>Todavía no hay ejecuciones.</p>"
    return _tabla(["Fecha (UTC)", "Modo", "Actualizados", "Fallos", "Reinicio"], filas)


def generar(ctx: Contexto, config: dict) -> str:
    comprobaciones, servicios = salud.comprobar(ctx)
    vulnerables = vulnerabilidades.analizar(ctx)
    fecha = ctx.ahora().strftime("%Y-%m-%d %H:%M UTC")
    filas_salud = [[c.nombre, salud.ETIQUETA[c.estado], c.detalle, c.explicacion] for c in comprobaciones]
    filas_vuln = [[h.riesgo, h.fuente, h.paquete, ", ".join(h.cves[:5]) + ("…" if len(h.cves) > 5 else ""),
                   "explotado activamente" if h.kev else ""] for h in vulnerables.hallazgos]
    servicios_html = _tabla(["Puerto", "Protocolo", "Programa", "Nota"],
                            [[str(s.puerto), s.protocolo, s.programa, s.riesgo] for s in servicios]) if servicios else ""
    return (f'<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Informe de Al Día</title>'
            f"<style>{ESTILO}</style></head><body><h1>Informe de Al Día</h1>"
            f"<p>Generado el {_e(fecha)} con Al Día para Linux {_e(__version__)}.</p>"
            f"<h2>Equipo</h2>{_tabla(['Dato', 'Valor'], datos_equipo(ctx))}"
            f"<h2>Actualizaciones pendientes</h2>{_seccion_pendiente(ctx, config)}"
            f"<h2>Salud</h2>{_tabla(['Comprobación', 'Estado', 'Detalle', 'Qué hacer'], filas_salud, [c.estado for c in comprobaciones])}"
            f"{servicios_html}"
            f"<h2>Fallos de seguridad conocidos</h2>"
            + (_tabla(["Riesgo", "Fuente", "Paquete", "CVE", "Nota"], filas_vuln) if filas_vuln
               else "<p>No hay fallos conocidos pendientes de corregir.</p>")
            + "".join(f"<p>Aviso: {_e(a)}</p>" for a in vulnerables.avisos)
            + f"<h2>Últimas ejecuciones</h2>{_seccion_historial(ctx)}</body></html>\n")


def comprobar_destino(ctx: Contexto, ruta: Path) -> None:
    """Como root solo se escribe en carpetas de root: nunca dentro de la carpeta de un usuario."""
    carpeta = Path(os.path.abspath(ruta)).parent
    if not carpeta.is_dir():
        raise ErrorInforme(f"no existe la carpeta {carpeta}")
    if ruta.is_symlink():
        raise ErrorInforme(f"{ruta} es un enlace simbólico")
    if ctx.es_root and hasattr(os, "geteuid") and sistema.problema_de_seguridad_en_ruta(carpeta):
        raise ErrorInforme("con sudo solo se guarda en carpetas de root; ejecuta «aldia informe» sin sudo")


def guardar(ctx: Contexto, config: dict, ruta: Path) -> Path:
    comprobar_destino(ctx, ruta)
    escribir(ruta, generar(ctx, config), modo=0o600)
    return ruta
