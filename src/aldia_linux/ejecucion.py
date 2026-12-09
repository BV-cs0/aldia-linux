"""Las órdenes «revisar» y «actualizar»."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import List, Optional, Sequence, Tuple

from . import gestores, registro, sistema
from .comando import mostrar, nombre_valido
from .contexto import Contexto
from .gestores import ErrorGestor, Gestor, Pendiente
from .salida import plural, tabla

CODIGO_OK, CODIGO_FALLOS, CODIGO_ERROR, CODIGO_OMITIDO = 0, 1, 2, 3
HORAS_ENTRE_EJECUCIONES = 20
TIEMPO_REFRESCO = 900
TIEMPO_INSTANTANEA = 1800
AVISO_PACMAN = "en Arch se actualiza a mano (sudo aldia actualizar --solo pacman) o con pacman.automatico"


@dataclass(frozen=True)
class Opciones:
    simular: bool = False
    programado: bool = False
    forzar: bool = False
    solo: Tuple[str, ...] = ()


@dataclass
class Plan:
    gestor: Gestor
    pendientes: List[Pendiente] = field(default_factory=list)
    incluidos: List[Pendiente] = field(default_factory=list)
    excluidos: List[Pendiente] = field(default_factory=list)
    error: str = ""
    pospuesto: str = ""
    refresco_fallido: bool = False


def seleccionar(ctx: Contexto, config: dict, opciones: Opciones) -> List[Gestor]:
    """Gestores instalados y habilitados. El firmware solo si está activado o se pide con --solo."""
    elegidos = []
    for g in gestores.detectar(ctx):
        if opciones.solo and g.fuente not in opciones.solo:
            continue
        pedido = g.fuente == "firmware" and g.fuente in opciones.solo
        if config["fuentes"].get(g.fuente, False) or pedido:
            elegidos.append(g)
    return elegidos


def preparar(g: Gestor, config: dict, refrescar: bool) -> Plan:
    plan = Plan(g)
    if refrescar:
        for argv in g.refrescar():
            r = g.correr(argv, timeout=TIEMPO_REFRESCO)
            if not g.correcto(r):
                plan.refresco_fallido = True
                g.avisar(f"no se pudo descargar la lista nueva ({r.resumen_error()}); se usa la anterior")
    try:
        plan.pendientes = g.listar()
    except ErrorGestor as e:
        plan.error = str(e)
        return plan
    excluir = set(config["excluir"])
    for p in plan.pendientes:
        if p.nombre in excluir or p.id in excluir:
            plan.excluidos.append(p)
        elif nombre_valido(p.id):
            plan.incluidos.append(p)
        else:
            g.avisar(f"se omite «{p.id}»: el nombre no es válido")
    return plan


def _filas(pendientes: Sequence[Pendiente]) -> List[List[str]]:
    return [[p.nombre, p.instalada, p.disponible, "seguridad" if p.seguridad else ""] for p in pendientes]


def _mostrar_plan(ctx: Contexto, plan: Plan, nota: str = "") -> None:
    g = plan.gestor
    ctx.decir(f"\n== {g.titulo} ==" + (f"  ({nota})" if nota else ""))
    for aviso in g.avisos:
        ctx.decir(f"Aviso: {aviso}")
    if plan.error:
        ctx.decir(f"No se pudo consultar: {plan.error}")
    elif not plan.pendientes:
        ctx.decir("Todo al día.")
    else:
        ctx.decir(tabla(["Paquete", "Instalada", "Disponible", ""], _filas(plan.pendientes), [40, 24, 24, 9]))
        for p in plan.excluidos:
            ctx.decir(f"Excluido en la configuración: {p.nombre}")


def _resumen_ultima(ctx: Contexto) -> None:
    ultimas = registro.leer(ctx.rutas, 1)
    if not ultimas:
        return
    e = ultimas[-1]
    estados = [el.get("estado") for el in e.get("elementos", [])]
    ctx.decir(f"Última ejecución ({e.get('modo', '?')}, {str(e.get('fin', ''))[:16].replace('T', ' ')}): "
              f"{plural(estados.count('actualizado'), 'actualizado', 'actualizados')}, "
              f"{plural(estados.count('fallo'), 'fallo', 'fallos')}.")


def _decir_reinicio(ctx: Contexto) -> bool:
    pendiente, motivo = sistema.reinicio_pendiente(ctx)
    if pendiente:
        ctx.decir(f"Hace falta reiniciar: {motivo}.")
    return bool(pendiente)


def revisar(ctx: Contexto, config: dict) -> int:
    detectados = gestores.detectar(ctx)
    if not detectados:
        ctx.decir("No se ha encontrado ningún gestor de paquetes compatible.")
        return CODIGO_ERROR
    _resumen_ultima(ctx)
    if not ctx.es_root:
        ctx.decir("Sin sudo se usa la última lista descargada por el sistema; con sudo se descarga de nuevo.")
    totales = []
    for g in detectados:
        nota = ""
        if not config["fuentes"].get(g.fuente, False):
            nota = ("no se instala sola: actívala en «fuentes.firmware» o usa --solo firmware"
                    if g.fuente == "firmware" else "deshabilitada en la configuración")
        plan = preparar(g, config, refrescar=ctx.es_root)
        _mostrar_plan(ctx, plan, nota)
        totales.append(f"{g.titulo}: {'error' if plan.error else len(plan.pendientes)}")
    ctx.decir("\nPendiente: " + ", ".join(totales) + ".")
    _decir_reinicio(ctx)
    return CODIGO_FALLOS if any(t.endswith(": error") for t in totales) else CODIGO_OK


def _debe_omitirse(ctx: Contexto, config: dict, opciones: Opciones) -> Optional[str]:
    if not opciones.programado:
        return None
    ultima = registro.ultima_completada(ctx.rutas)
    if not opciones.forzar and ultima and timedelta(0) <= ctx.ahora() - ultima < timedelta(hours=HORAS_ENTRE_EJECUCIONES):
        return f"la última ejecución terminó hace menos de {HORAS_ENTRE_EJECUCIONES} horas"
    estado = sistema.bateria(ctx.rutas.raiz)
    if estado and not estado[1] and estado[0] < config["bateriaMinima"]:
        return f"batería al {estado[0]} % sin cargador (mínimo {config['bateriaMinima']} %)"
    return None


def crear_instantanea(ctx: Contexto) -> str:
    """Instantánea con snapper o timeshift si hay alguno. Devuelve un aviso o ''."""
    if ctx.existe("snapper"):
        argv = ["snapper", "create", "--description", "Al Día", "--cleanup-algorithm", "number"]
    elif ctx.existe("timeshift"):
        argv = ["timeshift", "--create", "--comments", "Al Día", "--scripted"]
    else:
        return ""
    r = ctx.ejecutar(argv, timeout=TIEMPO_INSTANTANEA)
    return "" if r.ok else f"no se pudo crear la instantánea con {argv[0]}: {r.resumen_error()}"


def _simular(ctx: Contexto, planes: Sequence[Plan]) -> int:
    total = 0
    for plan in planes:
        _mostrar_plan(ctx, plan, plan.pospuesto)
        if plan.error or plan.pospuesto or not plan.incluidos:
            continue
        try:
            comandos = plan.gestor.comandos(plan.incluidos, plan.excluidos)
        except ErrorGestor as e:
            ctx.decir(f"No se actualizaría: {e}")
            continue
        ctx.decir("Se ejecutaría:")
        for argv in [*plan.gestor.refrescar(), *comandos]:
            ctx.decir(f"  {mostrar(argv)}")
        total += len(plan.incluidos)
    ctx.decir(f"\nSe actualizarían {plural(total, 'elemento', 'elementos')}. No se ha cambiado nada.")
    return CODIGO_OK


def _elemento(p: Pendiente, estado: str, despues: str = "", mensaje: str = "") -> dict:
    return {"fuente": p.fuente, "nombre": p.nombre, "antes": p.actual, "despues": despues,
            "estado": estado, "mensaje": mensaje, "seguridad": p.seguridad}


def aplicar(ctx: Contexto, config: dict, plan: Plan, sello: str) -> Tuple[List[dict], str, bool]:
    """Actualiza un gestor. Devuelve (elementos, error del gestor, pide reinicio)."""
    g = plan.gestor
    elementos = [_elemento(p, "excluido", mensaje="excluido en la configuración") for p in plan.excluidos]
    if plan.pospuesto:
        return elementos + [_elemento(p, "pospuesto", mensaje=plan.pospuesto) for p in plan.incluidos], "", False
    if not plan.incluidos:  # sin esto, «flatpak update» o «snap refresh» sin nombres lo actualizarían todo
        return elementos, "", False
    try:
        comandos = g.comandos(plan.incluidos, plan.excluidos)
    except ErrorGestor as e:
        return elementos + [_elemento(p, "fallo", mensaje=str(e)) for p in plan.incluidos], str(e), False
    if not comandos:
        motivo = "depende de paquetes excluidos"
        return elementos + [_elemento(p, "pospuesto", mensaje=motivo) for p in plan.incluidos], "", False
    registro_texto, fallo, reinicio = [], "", False
    for argv in comandos:
        r = g.correr(argv, timeout=config["timeoutMinutos"] * 60)
        registro_texto.append(f"$ {mostrar(argv)}\n{r.salida}{r.error}\n(código {r.codigo})\n")
        if g.repetir(r):
            r = g.correr(argv, timeout=config["timeoutMinutos"] * 60)
            registro_texto.append(f"$ {mostrar(argv)}\n{r.salida}{r.error}\n(código {r.codigo})\n")
        reinicio = reinicio or g.pide_reinicio(r)
        if not g.correcto(r):
            fallo = r.resumen_error()
    try:
        registro.escribir_log(ctx.rutas, f"{sello}-{g.fuente}.log", "\n".join(registro_texto))
    except OSError as e:
        g.avisar(f"no se pudo guardar el log: {e}")
    try:
        restantes = {(p.id, p.disponible) for p in g.listar()}
    except ErrorGestor:
        restantes = None
    for p in plan.incluidos:
        if restantes is None:
            elementos.append(_elemento(p, "fallo" if fallo else "desconocido", mensaje=fallo))
        elif (p.id, p.disponible) in restantes:
            if not fallo and g.estado_si_sigue != "fallo":
                reinicio = True
                elementos.append(_elemento(p, g.estado_si_sigue, p.disponible, "se termina de aplicar al reiniciar"))
            else:
                elementos.append(_elemento(p, "fallo", mensaje=fallo or "sigue pendiente tras actualizar"))
        else:
            elementos.append(_elemento(p, "actualizado", despues=p.disponible))
    return elementos, fallo, reinicio


def _mostrar_resultado(ctx: Contexto, elementos: Sequence[dict]) -> None:
    filas = [[e["fuente"], e["nombre"], e["antes"] or "-", e["despues"] or "-", e["estado"]]
             for e in elementos if e["estado"] != "actualizado" or len(elementos) <= 60]
    if filas:
        ctx.decir(tabla(["Fuente", "Paquete", "Antes", "Después", "Estado"], filas, [9, 36, 20, 20, 12]))


def _vulnerabilidades_graves(ctx: Contexto) -> List[str]:
    from . import vulnerabilidades  # importación tardía: solo hace falta al final

    try:
        informe = vulnerabilidades.analizar(ctx)
    except Exception as e:  # nunca debe tumbar la ejecución programada
        return [f"(no se pudieron comprobar: {e})"]
    return [h.paquete for h in informe.hallazgos if h.riesgo in ("Crítico", "Alto")]


def actualizar(ctx: Contexto, config: dict, opciones: Opciones) -> int:
    if not opciones.simular and not ctx.es_root:
        ctx.decir("Actualizar necesita permisos de administrador: sudo aldia actualizar")
        return CODIGO_ERROR
    with sistema.cerrojo(ctx.rutas.cerrojo if ctx.es_root else ctx.carpeta_cache() / "aldia.lock") as libre:
        if not libre:
            ctx.decir("Ya hay otra ejecución de Al Día en marcha.")
            return CODIGO_OMITIDO
        motivo = _debe_omitirse(ctx, config, opciones)
        if motivo:
            ctx.decir(f"Se omite la ejecución: {motivo}.")
            return CODIGO_OMITIDO
        return _actualizar(ctx, config, opciones)


def _actualizar(ctx: Contexto, config: dict, opciones: Opciones) -> int:
    elegidos = seleccionar(ctx, config, opciones)
    if not elegidos:
        ctx.decir("No hay ninguna fuente instalada y habilitada que actualizar.")
        return CODIGO_ERROR
    inicio = ctx.ahora()
    planes = []
    for g in elegidos:
        plan = preparar(g, config, refrescar=not opciones.simular)
        if opciones.programado and g.fuente == "pacman" and not config["pacman"]["automatico"]:
            plan.pospuesto = AVISO_PACMAN
        planes.append(plan)
    if opciones.simular:
        return _simular(ctx, planes)
    hay_trabajo = any(p.incluidos and not p.pospuesto and not p.error for p in planes)
    avisos = []
    if hay_trabajo and config["instantanea"]:
        aviso = crear_instantanea(ctx)
        if aviso:
            avisos.append(aviso)
    sello = inicio.strftime("%Y%m%d-%H%M%S")
    elementos, fuentes, reinicio = [], {}, False
    for plan in planes:
        if plan.error:
            fuentes[plan.gestor.fuente] = {"estado": "error", "mensaje": plan.error}
            continue
        nuevos, fallo, pide = aplicar(ctx, config, plan, sello) if plan.pendientes else ([], "", False)
        elementos += nuevos
        reinicio = reinicio or pide
        fuentes[plan.gestor.fuente] = {"estado": "fallo" if fallo else "ok", "mensaje": fallo,
                                       "avisos": list(plan.gestor.avisos)}
    pendiente, _motivo = sistema.reinicio_pendiente(ctx)
    reinicio = reinicio or bool(pendiente)
    hubo_fallo = any(f["estado"] != "ok" for f in fuentes.values()) or any(e["estado"] == "fallo" for e in elementos)
    codigo = CODIGO_FALLOS if hubo_fallo else CODIGO_OK
    graves = _vulnerabilidades_graves(ctx) if opciones.programado and config["vulnerabilidades"]["activado"] else []
    completada = not any(p.refresco_fallido or p.error for p in planes)
    entrada = {"inicio": inicio.isoformat(), "fin": ctx.ahora().isoformat(),
               "modo": "programado" if opciones.programado else "manual", "codigo": codigo,
               "solo": list(opciones.solo), "completada": completada,
               "reinicio": reinicio, "fuentes": fuentes, "elementos": elementos, "avisos": avisos,
               "vulnerabilidadesGraves": graves}
    try:
        registro.anotar(ctx.rutas, entrada)
    except OSError as e:
        ctx.decir(f"Aviso: no se pudo guardar el historial: {e}")
    registro.rotar_logs(ctx.rutas, config["diasLogs"], ctx.ahora())
    _contar(ctx, planes, elementos, avisos, reinicio, graves)
    return codigo


def _contar(ctx: Contexto, planes: Sequence[Plan], elementos: Sequence[dict], avisos: Sequence[str],
            reinicio: bool, graves: Sequence[str]) -> None:
    for plan in planes:
        for aviso in plan.gestor.avisos:
            ctx.decir(f"Aviso ({plan.gestor.titulo}): {aviso}")
        if plan.error:
            ctx.decir(f"{plan.gestor.titulo}: no se pudo consultar: {plan.error}")
    for aviso in avisos:
        ctx.decir(f"Aviso: {aviso}")
    _mostrar_resultado(ctx, elementos)
    estados = [e["estado"] for e in elementos]
    fallidos = sorted({e["nombre"] for e in elementos if e["estado"] == "fallo"})
    resumen = (f"Al Día: {plural(estados.count('actualizado'), 'actualizado', 'actualizados')}, "
               f"{plural(len(fallidos), 'fallido', 'fallidos')}")
    if fallidos:
        resumen += " (" + ", ".join(fallidos[:5]) + ("…" if len(fallidos) > 5 else "") + ")"
    pospuestos = estados.count("pospuesto")
    if pospuestos:
        resumen += f", {pospuestos} pendientes de hacer a mano"
    ctx.decir(resumen + "." + (" Reinicia para terminar." if reinicio else ""))
    if graves:
        ctx.decir("Siguen con fallos de seguridad graves: " + ", ".join(graves[:5]) + ".")
