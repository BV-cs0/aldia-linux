import copy
import json
import os
import time
import unittest
from datetime import timedelta

from helpers import AHORA, Caso, fixture, ok

from aldia_linux import ejecucion, registro
from aldia_linux.config import PREDETERMINADA
from aldia_linux.ejecucion import Opciones

ACTUALIZAR = ("apt-get", "-y")


def config(**cambios):
    c = copy.deepcopy(PREDETERMINADA)
    c.update(cambios)
    return c


class PruebaActualizar(Caso):
    def apt(self, despues="", codigo_actualizar=0, **opciones):
        return self.escenario(programas={"apt-get"} | set(opciones.pop("programas", ())), respuestas={
            ("apt-get", "-q", "update"): ok(),
            ("apt-get", "-s"): [ok(fixture("apt-simulacion.txt")), ok(despues)],
            ACTUALIZAR: ok("Setting up openssl ...", codigo_actualizar),
            **opciones.pop("respuestas", {})}, **opciones)

    def test_actualiza_y_anota_el_historial(self):
        e = self.apt()
        codigo = ejecucion.actualizar(e.ctx, config(), Opciones())
        self.assertEqual(codigo, 0)
        self.assertEqual(len(e.ejecutor.lanzados("apt-get")), 4)  # update, listar, actualizar, listar
        entrada, = registro.leer(e.ctx.rutas)
        self.assertEqual({el["estado"] for el in entrada["elementos"]}, {"actualizado"})
        self.assertEqual(entrada["modo"], "manual")
        self.assertTrue(list((e.raiz / "var/log/aldia").glob("*-apt.log")))
        self.assertIn("4 actualizados", e.texto)

    def test_lo_que_sigue_pendiente_es_un_fallo(self):
        e = self.apt(despues=fixture("apt-simulacion.txt"), codigo_actualizar=100)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 1)
        entrada, = registro.leer(e.ctx.rutas)
        self.assertEqual({el["estado"] for el in entrada["elementos"]}, {"fallo"})
        self.assertEqual(entrada["fuentes"]["apt"]["estado"], "fallo")

    def test_sin_root_no_actualiza(self):
        e = self.apt(es_root=False)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 2)
        self.assertEqual(e.ejecutor.llamadas, [])
        self.assertIn("sudo aldia actualizar", e.texto)

    def test_simular_consulta_pero_no_cambia_nada(self):
        e = self.apt(es_root=False)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(simular=True)), 0)
        self.assertEqual(e.ejecutor.lanzados("apt-get"), [e.ejecutor.llamadas[0]])
        self.assertIn("-s", e.ejecutor.llamadas[0])
        self.assertIn("apt-get -y -q", e.texto)
        self.assertIn("Se actualizarían 4 elementos", e.texto)
        self.assertEqual(registro.leer(e.ctx.rutas), [])

    def test_excluidos(self):
        e = self.apt(respuestas={("apt-get", "-y"): ok()})
        ejecucion.actualizar(e.ctx, config(excluir=["tzdata"]), Opciones())
        comando = [c for c in e.ejecutor.llamadas if "-y" in c][0]
        self.assertEqual(comando[-4:], ["install", "--only-upgrade", "libssl3t64", "openssl"])
        estados = {el["nombre"]: el["estado"] for el in registro.leer(e.ctx.rutas)[0]["elementos"]}
        self.assertEqual(estados["tzdata"], "excluido")

    def test_instantanea_antes_de_actualizar(self):
        e = self.apt(programas={"snapper"}, respuestas={("snapper",): ok("", 1, "Unknown config.")})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 0)
        programas = [c[0] for c in e.ejecutor.llamadas]
        self.assertLess(programas.index("snapper"), [i for i, c in enumerate(e.ejecutor.llamadas) if "-y" in c][0])
        self.assertIn("no se pudo crear la instantánea", e.texto)

    def test_sin_instantanea_si_esta_desactivada(self):
        e = self.apt(programas={"snapper"})
        ejecucion.actualizar(e.ctx, config(instantanea=False), Opciones())
        self.assertEqual(e.ejecutor.lanzados("snapper"), [])

    def test_avisa_si_hay_que_reiniciar(self):
        e = self.apt()
        (e.raiz / "run").mkdir()
        (e.raiz / "run/reboot-required").write_text("")
        ejecucion.actualizar(e.ctx, config(), Opciones())
        self.assertIn("Reinicia para terminar", e.texto)
        self.assertTrue(registro.leer(e.ctx.rutas)[0]["reinicio"])

    def test_borra_logs_antiguos(self):
        e = self.apt()
        viejo = e.raiz / "var/log/aldia/viejo.log"
        viejo.parent.mkdir(parents=True)
        viejo.write_text("x")
        antes = time.time() - 90 * 24 * 3600
        os.utime(viejo, (antes, antes))
        ejecucion.actualizar(e.ctx, config(), Opciones())
        self.assertFalse(viejo.exists())


class PruebaProgramado(Caso):
    def preparar(self, horas_desde_la_ultima=None, **opciones):
        e = self.escenario(programas={"apt-get"}, respuestas={
            ("apt-get", "-s"): [ok(fixture("apt-simulacion.txt")), ok("")], ("apt-get",): ok()}, **opciones)
        if horas_desde_la_ultima is not None:
            registro.anotar(e.ctx.rutas, {"fin": (AHORA - timedelta(hours=horas_desde_la_ultima)).isoformat(),
                                          "codigo": 1, "modo": "programado", "elementos": []})
        return e

    def test_regla_de_20_horas(self):
        e = self.preparar(horas_desde_la_ultima=2)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 3)
        self.assertEqual(e.ejecutor.llamadas, [])

    def test_forzar_omite_la_regla(self):
        e = self.preparar(horas_desde_la_ultima=2)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True, forzar=True)), 0)

    def test_pasadas_20_horas_se_ejecuta(self):
        e = self.preparar(horas_desde_la_ultima=21)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)
        self.assertEqual(registro.leer(e.ctx.rutas)[-1]["modo"], "programado")

    def test_sin_red_no_cuenta_y_se_reintenta(self):
        e = self.escenario(programas={"apt-get"}, respuestas={
            ("apt-get", "-q", "update"): ok("", 100, "E: Failed to fetch"), ("apt-get", "-s"): ok("")})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)
        self.assertFalse(registro.leer(e.ctx.rutas)[-1]["completada"])
        self.assertIsNone(registro.ultima_completada(e.ctx.rutas))
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)

    def test_manuales_y_parciales_no_bloquean_al_temporizador(self):
        e = self.preparar()
        registro.anotar(e.ctx.rutas, {"fin": AHORA.isoformat(), "codigo": 0, "modo": "manual", "elementos": []})
        registro.anotar(e.ctx.rutas, {"fin": AHORA.isoformat(), "codigo": 0, "modo": "programado",
                                      "solo": ["pacman"], "elementos": []})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)

    def test_reloj_atrasado_no_bloquea(self):
        e = self.preparar(horas_desde_la_ultima=-5)
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)

    def test_bateria_baja_sin_cargador(self):
        e = self.preparar()
        bat = e.raiz / "sys/class/power_supply/BAT0"
        bat.mkdir(parents=True)
        for nombre, valor in (("type", "Battery"), ("capacity", "30"), ("status", "Discharging")):
            (bat / nombre).write_text(valor + "\n")
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 3)
        self.assertIn("batería al 30 %", e.texto)
        (bat / "status").write_text("Charging\n")
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)


class PruebaFuentes(Caso):
    def test_pacman_programado_se_pospone(self):
        e = self.escenario(programas={"pacman", "checkupdates"}, os_release={"ID": "arch"},
                           respuestas={("checkupdates",): ok(fixture("checkupdates.txt")), ("pacman",): ok()})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(programado=True)), 0)
        self.assertFalse(any("-Syu" in c for c in e.ejecutor.lanzados("pacman")))
        self.assertIn("2 pendientes de hacer a mano", e.texto)
        ejecucion.actualizar(e.ctx, config(), Opciones())
        self.assertTrue(any(c[:2] == ["pacman", "-Syu"] for c in e.ejecutor.lanzados("pacman")))

    def test_pacman_automatico(self):
        e = self.escenario(programas={"pacman", "checkupdates"}, os_release={"ID": "arch"},
                           respuestas={("checkupdates",): ok(fixture("checkupdates.txt")), ("pacman",): ok()})
        ejecucion.actualizar(e.ctx, config(pacman={"automatico": True}), Opciones(programado=True))
        self.assertEqual(sum("-Syu" in c for c in e.ejecutor.lanzados("pacman")), 1)

    def firmware(self):
        return self.escenario(programas={"fwupdmgr"}, respuestas={
            ("fwupdmgr", "get-updates"): [ok(fixture("fwupd-get-updates.json")), ok("", 2)],
            ("fwupdmgr",): ok("Successfully installed firmware")})

    def test_firmware_no_se_instala_por_defecto(self):
        e = self.firmware()
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 2)
        self.assertEqual(e.ejecutor.llamadas, [])

    def test_firmware_con_solo(self):
        e = self.firmware()
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(solo=("firmware",))), 0)
        self.assertIn(["fwupdmgr", "refresh"], e.ejecutor.llamadas)
        self.assertTrue(any(c[:2] == ["fwupdmgr", "update"] for c in e.ejecutor.llamadas))

    def test_firmware_pendiente_de_reiniciar_no_es_un_fallo(self):
        e = self.escenario(programas={"fwupdmgr"}, respuestas={
            ("fwupdmgr", "get-updates"): ok(fixture("fwupd-get-updates.json")), ("fwupdmgr",): ok("Done")})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones(solo=("firmware",))), 0)
        elemento, = registro.leer(e.ctx.rutas)[0]["elementos"]
        self.assertEqual(elemento["estado"], "pendiente-reinicio")
        self.assertIn("Reinicia para terminar", e.texto)

    def test_zypper_se_repite_si_se_actualizo_a_si_mismo(self):
        e = self.escenario(programas={"zypper"}, os_release={"ID": "opensuse-leap"}, respuestas={
            ("zypper", "--non-interactive", "--xmlout", "list-updates"):
                [ok(fixture("zypper-list-updates.xml")), ok("<stream></stream>")],
            ("zypper", "--non-interactive", "update"): [ok("", 103), ok("")],
            ("zypper",): ok()})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 0)
        self.assertEqual(sum("update" in c for c in e.ejecutor.lanzados("zypper")), 2)

    def test_dnf_descarga_la_lista_antes(self):
        e = self.escenario(programas={"dnf"}, os_release={"ID": "fedora"},
                           respuestas={("dnf", "-q", "check-update"): ok(""), ("dnf",): ok()})
        ejecucion.revisar(e.ctx, config())
        self.assertEqual(e.ejecutor.llamadas[0], ["dnf", "-q", "makecache", "--refresh"])

    def test_flatpak_con_todo_excluido_no_se_toca(self):
        e = self.escenario(programas={"flatpak"}, respuestas={
            ("flatpak", "remote-ls"): ok("org.mozilla.firefox\t133.0\tstable\tflathub\n")})
        ejecucion.actualizar(e.ctx, config(excluir=["org.mozilla.firefox"]), Opciones())
        self.assertFalse(any("update" in c for c in e.ejecutor.lanzados("flatpak")))

    def test_un_gestor_roto_no_detiene_los_demas(self):
        e = self.escenario(programas={"apt-get", "snap"}, respuestas={
            ("apt-get", "-s"): ok("", 100, "E: dpkg was interrupted"), ("apt-get",): ok(),
            ("snap", "refresh", "--list"): [ok(fixture("snap-refresh-list.txt")), ok("")], ("snap",): ok()})
        self.assertEqual(ejecucion.actualizar(e.ctx, config(), Opciones()), 1)
        entrada = registro.leer(e.ctx.rutas)[0]
        self.assertEqual(entrada["fuentes"]["apt"]["estado"], "error")
        self.assertEqual(entrada["fuentes"]["snap"]["estado"], "ok")
        self.assertIn(["snap", "refresh"], e.ejecutor.llamadas)

    def test_solo_limita_las_fuentes(self):
        e = self.escenario(programas={"apt-get", "snap"}, respuestas={
            ("snap", "refresh", "--list"): ok(""), ("apt-get",): ok()})
        ejecucion.actualizar(e.ctx, config(), Opciones(solo=("snap",)))
        self.assertEqual(e.ejecutor.lanzados("apt-get"), [])


class PruebaRevisar(Caso):
    def test_muestra_lo_pendiente(self):
        e = self.escenario(programas={"apt-get", "fwupdmgr"}, es_root=False, respuestas={
            ("apt-get", "-s"): ok(fixture("apt-simulacion.txt")),
            ("fwupdmgr", "get-updates"): ok(fixture("fwupd-get-updates.json"))})
        self.assertEqual(ejecucion.revisar(e.ctx, config()), 0)
        self.assertIn("libssl3t64", e.texto)
        self.assertIn("seguridad", e.texto)
        self.assertIn("UEFI dbx", e.texto)
        self.assertIn("--solo firmware", e.texto)
        self.assertIn("Pendiente: APT: 4, Firmware (fwupd): 1.", e.texto)
        self.assertNotIn(["apt-get", "-q", "update"], e.ejecutor.llamadas)

    def test_como_root_descarga_la_lista(self):
        e = self.escenario(programas={"apt-get"}, respuestas={("apt-get",): ok("")})
        ejecucion.revisar(e.ctx, config())
        self.assertEqual(e.ejecutor.llamadas[0], ["apt-get", "-q", "update"])

    def test_sin_gestores(self):
        e = self.escenario()
        self.assertEqual(ejecucion.revisar(e.ctx, config()), 2)

    def test_resumen_de_la_ultima_ejecucion(self):
        e = self.escenario(programas={"apt-get"}, es_root=False, respuestas={("apt-get",): ok("")})
        registro.anotar(e.ctx.rutas, {"fin": AHORA.isoformat(), "modo": "programado", "codigo": 0,
                                      "elementos": [{"estado": "actualizado"}] * 3})
        ejecucion.revisar(e.ctx, config())
        self.assertIn("Última ejecución (programado, 2026-12-09 12:00): 3 actualizados, 0 fallos.", e.texto)


class PruebaHistorial(Caso):
    def test_lineas_danadas_se_ignoran(self):
        e = self.escenario()
        e.ctx.rutas.datos.mkdir(parents=True)
        e.ctx.rutas.historial.write_text('{"codigo": 0, "modo": "programado", "fin": "2026-12-01T10:00:00+00:00"}\nbasura\n[1]\n')
        self.assertEqual(len(registro.leer(e.ctx.rutas)), 1)
        self.assertEqual(registro.ultima_completada(e.ctx.rutas).day, 1)
        self.assertEqual(json.loads(e.ctx.rutas.historial.read_text().splitlines()[0])["codigo"], 0)


if __name__ == "__main__":
    unittest.main()
