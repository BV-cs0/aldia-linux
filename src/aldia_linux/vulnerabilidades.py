"""Fallos de seguridad conocidos que siguen sin corregir en este equipo.

Cada distribución publica sus avisos de seguridad, así que se usan ellos en lugar de buscar por
nombre de programa en NVD (las distribuciones corrigen fallos sin cambiar la versión del programa
y esa búsqueda daría falsos positivos):

- Debian, Ubuntu y derivadas: las actualizaciones que vienen del repositorio de seguridad, con sus
  CVE según OSV (api.osv.dev).
- Fedora, RHEL y derivadas: «dnf updateinfo».
- openSUSE: los parches de la categoría «security» de zypper.
- Arch Linux: el rastreador de seguridad de Arch (security.archlinux.org).

Después se cruza con la lista de CISA de fallos que se están aprovechando (KEV) y con la
probabilidad de que se aprovechen (EPSS de FIRST).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Optional, Tuple

from . import gestores
from .comando import nombre_valido
from .contexto import Contexto
from .ficheros import Cache
from .gestores import Apt, Dnf, ErrorGestor, Pacman, Zypper
from .gestores.pacman import vercmp
from .red import ErrorRed, obtener_json
from .salida import plural, tabla

URL_OSV = "https://api.osv.dev/v1/querybatch"
URL_ARCH = "https://security.archlinux.org/issues/all.json"
URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
URL_EPSS = "https://api.first.org/data/v1/epss?cve="
UN_DIA = 24 * 3600
LOTE_OSV = 500
LOTE_EPSS = 100
EPSS_ALTO = 0.1
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
ORDEN_RIESGO = ("Crítico", "Alto", "Medio", "Bajo")

CODENOMBRES_UBUNTU = {"focal": "20.04", "jammy": "22.04", "noble": "24.04", "oracular": "24.10",
                      "plucky": "25.04", "questing": "25.10", "resolute": "26.04"}
CODENOMBRES_DEBIAN = {"bullseye": "11", "bookworm": "12", "trixie": "13"}
_SEVERIDAD = {"critical": "crítica", "important": "alta", "high": "alta", "moderate": "media",
              "medium": "media", "low": "baja"}
_PESO_SEVERIDAD = {"crítica": 4, "alta": 3, "media": 2, "baja": 1, "": 0}


@dataclass
class Hallazgo:
    fuente: str
    paquete: str
    version: str = ""
    cves: List[str] = field(default_factory=list)
    severidad: str = ""
    parche: bool = True
    kev: bool = False
    ransomware: bool = False
    epss: float = 0.0
    riesgo: str = ""


@dataclass
class Informe:
    hallazgos: List[Hallazgo] = field(default_factory=list)
    revisados: int = 0
    avisos: List[str] = field(default_factory=list)


def normalizar_severidad(texto: str) -> str:
    return _SEVERIDAD.get(str(texto).strip().lower(), "")


def peor(*severidades: str) -> str:
    return max(severidades, key=lambda s: _PESO_SEVERIDAD.get(s, 0), default="")


def ecosistema_osv(osr: dict) -> Optional[str]:
    """Nombre del ecosistema de OSV para esta distribución (p. ej. «Ubuntu:24.04:LTS»)."""
    ident, parecidas = osr.get("ID", ""), osr.get("ID_LIKE", "").split()
    version = osr.get("VERSION_ID", "")
    if ident == "debian" and version.isdigit():
        return f"Debian:{version}"
    if ident != "ubuntu":
        version = CODENOMBRES_UBUNTU.get(osr.get("UBUNTU_CODENAME", ""), "") if "ubuntu" in parecidas else ""
        if not version and "debian" in parecidas:
            debian = CODENOMBRES_DEBIAN.get(osr.get("DEBIAN_CODENAME", "") or osr.get("VERSION_CODENAME", ""))
            return f"Debian:{debian}" if debian else None
    if not re.fullmatch(r"\d{2}\.\d{2}", version):
        return None
    lts = version.endswith(".04") and int(version[:2]) % 2 == 0
    return f"Ubuntu:{version}:LTS" if lts else f"Ubuntu:{version}"


def calcular_riesgo(h: Hallazgo) -> str:
    if h.kev or h.severidad == "crítica":
        return "Crítico"
    if h.severidad == "alta" or h.epss >= EPSS_ALTO:
        return "Alto"
    if h.severidad == "baja":
        return "Bajo"
    return "Medio"


# --- Debian y Ubuntu -------------------------------------------------------------------------

def _fuentes_dpkg(ctx: Contexto, nombres: List[str]) -> Dict[str, Tuple[str, str]]:
    """{paquete binario: (paquete fuente, versión fuente)}. OSV trabaja con los paquetes fuente."""
    nombres = [n for n in nombres if nombre_valido(n)]
    if not nombres:
        return {}
    r = ctx.ejecutar(["dpkg-query", "-W", "-f", "${binary:Package}\t${source:Package}\t${source:Version}\n",
                      "--", *nombres], timeout=120)
    mapa = {}
    for linea in r.salida.splitlines():
        partes = linea.split("\t")
        if len(partes) == 3 and partes[1]:
            mapa[partes[0]] = (partes[1], partes[2])
            mapa.setdefault(partes[0].split(":")[0], (partes[1], partes[2]))
    return mapa


def _consultar_osv(ctx: Contexto, ecosistema: str, paquetes: List[Tuple[str, str]]) -> List[List[str]]:
    resultados: List[List[str]] = []
    for i in range(0, len(paquetes), LOTE_OSV):
        lote = paquetes[i:i + LOTE_OSV]
        consulta = {"queries": [{"package": {"name": n, "ecosystem": ecosistema}, "version": v} for n, v in lote]}
        datos = obtener_json(ctx.http, URL_OSV, consulta)
        if not isinstance(datos, dict):
            raise ErrorRed("respuesta no válida de OSV")
        for res in (datos.get("results") or [])[:len(lote)]:
            res = res if isinstance(res, dict) else {}
            ids = [str(v.get("id", "")) for v in res.get("vulns") or [] if isinstance(v, dict)]
            resultados.append(sorted({m.group(0) for i_ in ids for m in [_CVE.search(i_)] if m}))
    return resultados


def _de_apt(ctx: Contexto, informe: Informe) -> List[Hallazgo]:
    seguridad = [p for p in Apt(ctx).listar() if p.seguridad]
    informe.revisados += len(seguridad)
    if not seguridad:
        return []
    mapa = _fuentes_dpkg(ctx, [p.nombre for p in seguridad]) if ctx.existe("dpkg-query") else {}
    por_fuente: Dict[Tuple[str, str], List[str]] = {}
    for p in seguridad:
        clave = mapa.get(p.nombre, (p.nombre.split(":")[0], p.actual))
        por_fuente.setdefault(clave, []).append(p.nombre)
    claves = list(por_fuente)
    hallazgos = [Hallazgo("apt", n, v) for n, v in claves]
    ecosistema = ecosistema_osv(ctx.os_release or {})
    if not ecosistema:
        informe.avisos.append("OSV no tiene datos de esta distribución: se muestran sin CVE")
        return hallazgos
    try:
        for h, cves in zip(hallazgos, _consultar_osv(ctx, ecosistema, claves)):
            h.cves = cves
    except ErrorRed as e:
        informe.avisos.append(f"No se pudo consultar OSV ({e}): se muestran sin CVE")
    return hallazgos


# --- Fedora, openSUSE y Arch -----------------------------------------------------------------

def _de_dnf(ctx: Contexto, informe: Informe) -> List[Hallazgo]:
    avisos = Dnf(ctx).avisos_de_seguridad()
    informe.revisados += len(avisos)
    hallazgos = []
    for paquete, entradas in sorted(avisos.items()):
        cves = sorted({c for c, _ in entradas if _CVE.fullmatch(c)})
        severidad = peor(*(normalizar_severidad(s) for _, s in entradas))
        hallazgos.append(Hallazgo("dnf", paquete, "", cves, severidad))
    return hallazgos


def _de_zypper(ctx: Contexto, informe: Informe) -> List[Hallazgo]:
    parches = Zypper(ctx).parches_de_seguridad()
    informe.revisados += len(parches)
    return [Hallazgo("zypper", p.nombre, "", list(p.cves), normalizar_severidad(p.severidad)) for p in parches]


def evaluar_arch(grupos: Iterable[dict], instalados: Dict[str, str]) -> List[Hallazgo]:
    """Cruza los avisos del rastreador de Arch (AVG) con los paquetes instalados."""
    por_paquete: Dict[str, Hallazgo] = {}
    for avg in grupos:
        if not isinstance(avg, dict) or avg.get("status") == "Not affected":
            continue
        arreglado, afectado = avg.get("fixed"), avg.get("affected")
        for paquete in avg.get("packages") or []:
            version = instalados.get(paquete)
            if not version:
                continue
            if arreglado:
                if vercmp(version, str(arreglado)) >= 0:
                    continue
                parche = avg.get("status") != "Testing"  # en Testing la corrección aún no está en los repos estables
            elif avg.get("status") == "Vulnerable" and afectado and vercmp(version, str(afectado)) >= 0:
                parche = False
            else:
                continue
            h = por_paquete.setdefault(paquete, Hallazgo("pacman", paquete, version, parche=parche))
            h.cves = sorted(set(h.cves) | {c for c in avg.get("issues") or [] if _CVE.fullmatch(str(c))})
            h.severidad = peor(h.severidad, normalizar_severidad(avg.get("severity", "")))
            h.parche = h.parche or parche
    return sorted(por_paquete.values(), key=lambda h: h.paquete)


def _de_pacman(ctx: Contexto, informe: Informe, cache: Cache) -> List[Hallazgo]:
    instalados = Pacman(ctx).instalados()
    informe.revisados += len(instalados)
    grupos = _con_cache(ctx, cache, "arch", URL_ARCH, informe, "el rastreador de seguridad de Arch")
    return evaluar_arch(grupos or [], instalados)


# --- KEV y EPSS ------------------------------------------------------------------------------

def _con_cache(ctx: Contexto, cache: Cache, clave: str, url: str, informe: Informe, nombre: str):
    datos = cache.leer(clave, UN_DIA, ctx.ahora())
    if datos is not None:
        return datos
    try:
        datos = obtener_json(ctx.http, url)
    except ErrorRed as e:
        viejo = cache.leer_con_fecha(clave)
        if viejo:
            horas = int((ctx.ahora().timestamp() - viejo[0]) // 3600)
            informe.avisos.append(f"Sin conexión con {nombre}: se usan datos de hace {horas} h")
            return viejo[1]
        informe.avisos.append(f"No se pudo consultar {nombre} ({e})")
        return None
    cache.guardar(clave, datos, ctx.ahora())
    return datos


def _kev(ctx: Contexto, cache: Cache, informe: Informe) -> Dict[str, bool]:
    datos = _con_cache(ctx, cache, "kev", URL_KEV, informe, "la lista KEV de CISA")
    lista = datos.get("vulnerabilities", []) if isinstance(datos, dict) else []
    return {str(v.get("cveID")): str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            for v in lista if isinstance(v, dict)}


def _epss(ctx: Contexto, cache: Cache, cves: List[str], informe: Informe) -> Dict[str, float]:
    guardado = cache.leer("epss", UN_DIA, ctx.ahora()) or {}
    faltan = [c for c in cves if c not in guardado]
    try:
        for i in range(0, len(faltan), LOTE_EPSS):
            lote = faltan[i:i + LOTE_EPSS]
            datos = obtener_json(ctx.http, URL_EPSS + ",".join(lote))
            for fila in datos.get("data", []) if isinstance(datos, dict) else []:
                guardado[str(fila.get("cve"))] = float(fila.get("epss", 0) or 0)
            guardado.update({c: guardado.get(c, 0.0) for c in lote})
    except (ErrorRed, ValueError, TypeError) as e:
        informe.avisos.append(f"No se pudo consultar EPSS ({e})")
    if faltan:
        cache.guardar("epss", guardado, ctx.ahora())
    return guardado


def enriquecer(hallazgos: List[Hallazgo], kev: Dict[str, bool], epss: Dict[str, float]) -> List[Hallazgo]:
    resultado = []
    for h in hallazgos:
        nuevo = replace(h, kev=any(c in kev for c in h.cves), ransomware=any(kev.get(c, False) for c in h.cves),
                        epss=max([epss.get(c, 0.0) for c in h.cves], default=0.0))
        resultado.append(replace(nuevo, riesgo=calcular_riesgo(nuevo)))
    return sorted(resultado, key=lambda h: (ORDEN_RIESGO.index(h.riesgo), -h.epss, h.paquete))


def analizar(ctx: Contexto) -> Informe:
    informe = Informe()
    cache = Cache(ctx.carpeta_cache())
    hallazgos: List[Hallazgo] = []
    recolectores = {"apt": lambda: _de_apt(ctx, informe), "dnf": lambda: _de_dnf(ctx, informe),
                    "zypper": lambda: _de_zypper(ctx, informe), "pacman": lambda: _de_pacman(ctx, informe, cache)}
    for g in gestores.detectar(ctx):
        recolector = recolectores.get(g.fuente)
        if recolector is None:
            continue
        try:
            hallazgos += recolector()
        except ErrorGestor as e:
            informe.avisos.append(f"{g.titulo}: {e}")
    cves = sorted({c for h in hallazgos for c in h.cves})
    kev = _kev(ctx, cache, informe) if cves else {}
    epss = _epss(ctx, cache, cves, informe) if cves else {}
    informe.hallazgos = enriquecer(hallazgos, kev, epss)
    return informe


def _nota(h: Hallazgo) -> str:
    partes = []
    if h.kev:
        partes.append("explotado activamente" + (" (ransomware)" if h.ransomware else ""))
    if h.epss >= EPSS_ALTO:
        partes.append(f"EPSS {h.epss:.0%}")
    partes.append("actualízalo: sudo aldia actualizar" if h.parche else "aún sin corrección publicada")
    return "; ".join(partes)


def mostrar(ctx: Contexto, informe: Informe) -> None:
    for aviso in informe.avisos:
        ctx.decir(f"Aviso: {aviso}")
    if informe.hallazgos:
        filas = [[h.riesgo, h.fuente, h.paquete, plural(len(h.cves), "CVE", "CVE"),
                  (h.cves[0] if len(h.cves) == 1 else ", ".join(h.cves[:2]) + ("…" if len(h.cves) > 2 else "")),
                  _nota(h)] for h in informe.hallazgos]
        ctx.decir(tabla(["Riesgo", "Fuente", "Paquete", "Fallos", "Ejemplos", "Qué hacer"], filas,
                        [7, 7, 30, 8, 30, 60]))
        ctx.decir("Detalles de cada fallo: https://nvd.nist.gov/vuln/detail/<CVE>")
    graves = sum(1 for h in informe.hallazgos if h.riesgo in ("Crítico", "Alto"))
    ctx.decir(f"Revisados {plural(informe.revisados, 'elemento', 'elementos')}: "
              f"{plural(len(informe.hallazgos), 'con fallos conocidos', 'con fallos conocidos')}, "
              f"{plural(graves, 'grave', 'graves')}.")
