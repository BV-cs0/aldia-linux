import io
import json
import os
import re
import unittest
from contextlib import redirect_stderr
from pathlib import Path, PurePosixPath

from helpers import ROOT, Caso, ok

from aldia_linux import __version__, actualizacion, cli, comando, config, informe, instalacion, sistema
from aldia_linux.comando import ErrorComando

POSIX = os.name == "posix"


class PruebaConfig(Caso):
    def cargar(self, contenido):
        e = self.escenario()
        e.ctx.rutas.etc.mkdir(parents=True)
        e.ctx.rutas.config.write_text(contenido, encoding="utf-8")
        return config.cargar(e.ctx.rutas.config, es_root=False)

    def test_sin_fichero_usa_los_valores_por_defecto(self):
        e = self.escenario()
        valores, avisos = config.cargar(e.ctx.rutas.config, es_root=False)
        self.assertEqual((valores, avisos), (config.PREDETERMINADA, []))
        self.assertFalse(valores["fuentes"]["firmware"])
        self.assertFalse(valores["pacman"]["automatico"])

    def test_valores_no_validos(self):
        valores, avisos = self.cargar(json.dumps({
            "fuentes": {"snap": False, "apt": "sí"}, "bateriaMinima": 150, "horaDiaria": "25:00",
            "excluir": ["firefox", "--all", "a b"], "instantanea": 1, "otra": True}))
        self.assertFalse(valores["fuentes"]["snap"])
        self.assertTrue(valores["fuentes"]["apt"])
        self.assertEqual(valores["bateriaMinima"], 50)
        self.assertEqual(valores["horaDiaria"], "12:00")
        self.assertEqual(valores["excluir"], ["firefox"])
        self.assertTrue(valores["instantanea"])
        self.assertEqual(len(avisos), 6)

    def test_json_roto(self):
        valores, avisos = self.cargar("{roto")
        self.assertEqual(valores, config.PREDETERMINADA)
        self.assertTrue(avisos)

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid") and os.geteuid() != 0, "necesita Linux sin root")
    def test_como_root_ignora_una_configuracion_que_otros_pueden_cambiar(self):
        e = self.escenario()
        e.ctx.rutas.etc.mkdir(parents=True)
        e.ctx.rutas.config.write_text('{"fuentes": {"apt": false}}')
        valores, avisos = config.cargar(e.ctx.rutas.config, es_root=True)
        self.assertTrue(valores["fuentes"]["apt"])
        self.assertIn("otros usuarios", avisos[0])


class PruebaComando(unittest.TestCase):
    def test_nombres(self):
        for bueno in ("openssl", "libssl3t64", "libc6:i386", "org.mozilla.firefox", "g++", "python3.12"):
            self.assertTrue(comando.nombre_valido(bueno), bueno)
        for malo in ("-rf", "--all", "a b", "", "$(id)", "a;b", "x" * 300, None):
            self.assertFalse(comando.nombre_valido(malo), malo)

    def test_solo_listas(self):
        for argv in ("apt-get update", [], ["a", 1], ["a\x00b"]):
            with self.assertRaises(ErrorComando):
                comando.ejecutar(argv)

    def test_programa_inexistente(self):
        self.assertEqual(comando.ejecutar(["programa-que-no-existe-aldia"]).codigo, 127)

    @unittest.skipUnless(POSIX, "necesita Linux")
    def test_nunca_pasa_por_un_shell(self):
        r = comando.ejecutar(["echo", "$HOME;", "`id`"])
        self.assertEqual(r.salida.strip(), "$HOME; `id`")

    @unittest.skipUnless(POSIX, "necesita Linux")
    def test_entorno_minimo_y_tiempo_limite(self):
        os.environ["ALDIA_PRUEBA_SECRETO"] = "1"
        try:
            self.assertNotIn("ALDIA_PRUEBA_SECRETO", comando.ejecutar(["env"]).salida)
        finally:
            del os.environ["ALDIA_PRUEBA_SECRETO"]
        self.assertIn("LC_ALL=C", comando.ejecutar(["env"]).salida)
        r = comando.ejecutar(["sleep", "5"], timeout=0.2)
        self.assertTrue(r.tiempo_agotado)

    def test_quita_caracteres_de_control_de_la_salida(self):
        from aldia_linux.salida import tabla
        self.assertNotIn("", tabla(["A"], [["mal]0;titulo"]], [40]))
        self.assertNotIn("", comando.Resultado(1, "", "E: [2Jborrado").resumen_error())

    def test_mostrar(self):
        self.assertEqual(comando.mostrar(["apt-get", "-o", "a b"]), "apt-get -o 'a b'")


class PruebaInstalacion(Caso):
    def test_calendario(self):
        self.assertEqual(instalacion.calendario("12:00"), "*-*-* 12..23:00:00")
        self.assertEqual(instalacion.calendario("07:30"), "*-*-* 07..23:30:00")
        self.assertEqual(instalacion.calendario("23:15"), "*-*-* 23:15:00")

    def test_unidades(self):
        servicio = instalacion.texto_servicio("/usr/bin/python3", PurePosixPath("/opt/aldia/aldia"))
        self.assertIn("ExecStart=/usr/bin/python3 -I /opt/aldia/aldia actualizar --programado", servicio)
        self.assertIn("Type=oneshot", servicio)
        temporizador = instalacion.texto_temporizador("12:00")
        self.assertIn("Persistent=true", temporizador)
        self.assertIn("WantedBy=timers.target", temporizador)
        lanzador = instalacion.texto_lanzador("/usr/bin/python3", PurePosixPath("/opt/aldia"))
        self.assertTrue(lanzador.startswith("#!/usr/bin/python3 -I\n"))
        self.assertIn("sys.path.insert(0, '/opt/aldia')", lanzador)

    def test_sin_root(self):
        e = self.escenario(es_root=False, programas={"systemctl"})
        self.assertEqual(instalacion.instalar(e.ctx, config.PREDETERMINADA), 2)
        self.assertEqual(instalacion.desinstalar(e.ctx, todo=True), 2)
        self.assertEqual(e.ejecutor.llamadas, [])

    def test_sin_systemd(self):
        e = self.escenario()
        self.assertEqual(instalacion.instalar(e.ctx, config.PREDETERMINADA), 2)
        self.assertIn("systemd", e.texto)

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid") and os.geteuid() != 0, "necesita Linux sin root")
    def test_no_instala_si_otros_pueden_cambiar_el_programa(self):
        # En una carpeta temporal del usuario la copia no es de root: el servicio no debe crearse.
        e = self.escenario(programas={"systemctl"}, respuestas={("/usr/bin/python3",): ok("True\n")})
        self.assertEqual(instalacion.instalar(e.ctx, config.PREDETERMINADA), 2)
        self.assertIn("No se instala el servicio", e.texto)
        self.assertFalse((e.ctx.rutas.systemd / "aldia.service").exists())

    def test_desinstalar_todo(self):
        e = self.escenario(programas={"systemctl"}, respuestas={("systemctl",): ok()})
        rutas = e.ctx.rutas
        for carpeta in (rutas.programa / "aldia_linux", rutas.etc, rutas.datos, rutas.logs, rutas.systemd):
            carpeta.mkdir(parents=True)
        (rutas.systemd / "aldia.timer").write_text("x")
        (rutas.systemd / "otro.timer").write_text("x")
        self.assertEqual(instalacion.desinstalar(e.ctx, todo=True), 0)
        for ruta in (rutas.programa, rutas.etc, rutas.datos, rutas.logs, rutas.systemd / "aldia.timer"):
            self.assertFalse(ruta.exists(), ruta)
        self.assertTrue((rutas.systemd / "otro.timer").exists())
        self.assertIn(["systemctl", "disable", "--now", "aldia.timer"], e.ejecutor.llamadas)

    def test_desinstalar_conserva_los_datos(self):
        e = self.escenario(programas={"systemctl"}, respuestas={("systemctl",): ok()})
        e.ctx.rutas.datos.mkdir(parents=True)
        instalacion.desinstalar(e.ctx, todo=False)
        self.assertTrue(e.ctx.rutas.datos.exists())


class PruebaRutaSegura(unittest.TestCase):
    @unittest.skipUnless(POSIX, "necesita Linux")
    def test_rutas_del_sistema_y_del_usuario(self):
        self.assertIsNone(sistema.problema_de_seguridad_en_ruta(Path("/usr/bin")))
        if os.geteuid() != 0:
            self.assertIsNotNone(sistema.problema_de_seguridad_en_ruta(Path.home()))


class PruebaInforme(Caso):
    def test_sin_datos_personales_y_escapado(self):
        e = self.escenario(programas={"apt-get"}, respuestas={
            ("apt-get", "-s"): ok("Inst <script>x</script> [1] (2 Ubuntu:24.04/noble-security [amd64])\n")})
        (e.raiz / "etc").mkdir()
        (e.raiz / "etc/hostname").write_text("equipo-de-bryan\n")
        dmi = e.raiz / "sys/class/dmi/id"
        dmi.mkdir(parents=True)
        (dmi / "sys_vendor").write_text("LENOVO\n")
        (dmi / "product_name").write_text("ThinkPad X1\n")
        (dmi / "product_serial").write_text("PF123456\n")
        html = informe.generar(e.ctx, config.PREDETERMINADA)
        self.assertIn("LENOVO ThinkPad X1", html)
        self.assertNotIn("PF123456", html)
        self.assertNotIn("equipo-de-bryan", html)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_guardar(self):
        e = self.escenario(es_root=False)
        destino = e.raiz / "informe.html"
        informe.guardar(e.ctx, config.PREDETERMINADA, destino)
        self.assertTrue(destino.read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid") and os.geteuid() != 0, "necesita Linux sin root")
    def test_como_root_no_escribe_en_carpetas_de_usuarios(self):
        e = self.escenario(es_root=True)
        with self.assertRaises(informe.ErrorInforme):
            informe.guardar(e.ctx, config.PREDETERMINADA, e.raiz / "informe.html")


class PruebaCli(Caso):
    def main(self, *argv, **opciones):
        e = self.escenario(**opciones)
        with redirect_stderr(io.StringIO()):
            codigo = cli.main(list(argv), e.ctx)
        return codigo, e

    def test_config(self):
        codigo, e = self.main("config", es_root=False)
        self.assertEqual(codigo, 0)
        self.assertIn('"firmware": false', e.texto)

    def test_historial_vacio(self):
        codigo, e = self.main("historial")
        self.assertEqual(codigo, 0)
        self.assertIn("Todavía no hay ejecuciones", e.texto)

    def test_solo_no_valido(self):
        with redirect_stderr(io.StringIO()) as errores, self.assertRaises(SystemExit) as cm:
            cli.main(["actualizar", "--solo", "apt,winget"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("fuentes válidas", errores.getvalue())

    def test_actualizar_sin_root(self):
        codigo, e = self.main("actualizar", es_root=False, programas={"apt-get"})
        self.assertEqual(codigo, 2)

    def test_sin_orden(self):
        with redirect_stderr(io.StringIO()), redirect_stdout_silencio():
            self.assertEqual(cli.main([]), 2)


def redirect_stdout_silencio():
    from contextlib import redirect_stdout
    return redirect_stdout(io.StringIO())


class PruebaAvisoVersion(unittest.TestCase):
    def test_comparacion(self):
        self.assertTrue(actualizacion.hay_version_nueva("0.1.0", "0.2.0"))
        self.assertFalse(actualizacion.hay_version_nueva("0.1.0", "0.1"))
        self.assertFalse(actualizacion.hay_version_nueva("0.1.0", "0.2.0rc1"))

    def test_nunca_se_instala_solo(self):
        codigo = (ROOT / "src/aldia_linux/actualizacion.py").read_text(encoding="utf-8")
        self.assertNotIn("subprocess", codigo)
        self.assertNotIn("pip install", codigo.replace("(o pip install -U aldia-linux)", ""))


class PruebaRepositorio(unittest.TestCase):
    def test_version_coherente(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(__version__, readme)

    def test_sin_shell_true_ni_os_system(self):
        for fichero in (ROOT / "src").rglob("*.py"):
            texto = fichero.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"shell\s*=\s*True|os\.system|os\.popen", texto), fichero)

    def test_un_solo_sitio_lanza_programas(self):
        for fichero in (ROOT / "src").rglob("*.py"):
            if fichero.name != "comando.py":
                self.assertNotIn("subprocess", fichero.read_text(encoding="utf-8"), fichero)


if __name__ == "__main__":
    unittest.main()
