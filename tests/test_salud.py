import unittest
from datetime import date

from helpers import Caso, HttpFalso, fixture, ok

from aldia_linux import salud

HOY = date(2026, 12, 9)


class PruebaServicios(unittest.TestCase):
    def test_agrupa_y_quita_los_locales(self):
        servicios = salud.parsear_ss(fixture("ss-tulpn.txt"))
        self.assertEqual([(s.puerto, s.programa) for s in servicios], [(22, "sshd"), (445, "smbd")])
        self.assertIn("Samba", servicios[1].riesgo)
        self.assertEqual(servicios[0].riesgo, "")

    def test_sin_root_no_hay_programa(self):
        servicio, = salud.parsear_ss("tcp LISTEN 0 128 0.0.0.0:3389 0.0.0.0:*\n")
        self.assertEqual((servicio.puerto, servicio.programa), (3389, "?"))

    def test_comprobacion(self):
        self.assertEqual(salud.comprobacion_servicios(salud.parsear_ss(fixture("ss-tulpn.txt"))).estado, salud.AVISO)
        self.assertEqual(salud.comprobacion_servicios([]).estado, salud.BIEN)


class PruebaSoporte(unittest.TestCase):
    def test_fechas(self):
        self.assertEqual(salud.evaluar_soporte({"eol": "2029-05-31"}, HOY, "Ubuntu").estado, salud.BIEN)
        self.assertEqual(salud.evaluar_soporte({"eol": "2027-01-15"}, HOY, "X").estado, salud.AVISO)
        self.assertEqual(salud.evaluar_soporte({"eol": False}, HOY, "X").estado, salud.BIEN)
        caducada = salud.evaluar_soporte({"eol": "2025-05-31", "extendedSupport": "2030-04-02"}, HOY, "Ubuntu 20.04")
        self.assertEqual(caducada.estado, salud.MAL)
        self.assertIn("2030-04-02", caducada.explicacion)
        self.assertEqual(salud.evaluar_soporte({"eol": True}, HOY, "X").estado, salud.MAL)


class PruebaComprobaciones(Caso):
    def test_consulta_endoflife_y_prueba_la_version_mayor(self):
        http = HttpFalso({"https://endoflife.date/api/rhel/9.json": {"eol": "2032-05-31"}})
        e = self.escenario(os_release={"ID": "rhel", "VERSION_ID": "9.4", "PRETTY_NAME": "RHEL 9.4"}, http=http)
        self.assertEqual(salud.soporte(e.ctx).estado, salud.BIEN)
        self.assertEqual([u for u, _ in http.peticiones], ["https://endoflife.date/api/rhel/9.4.json",
                                                            "https://endoflife.date/api/rhel/9.json"])

    def test_distribucion_continua(self):
        e = self.escenario(os_release={"ID": "arch", "PRETTY_NAME": "Arch Linux"})
        self.assertEqual(salud.soporte(e.ctx).estado, salud.BIEN)

    def test_sin_conexion(self):
        e = self.escenario()
        self.assertEqual(salud.soporte(e.ctx).estado, salud.DESCONOCIDO)

    def test_cortafuegos(self):
        e = self.escenario(programas={"ufw"}, respuestas={("ufw", "status"): ok("Status: active\n")})
        self.assertEqual(salud.cortafuegos(e.ctx).estado, salud.BIEN)
        e = self.escenario(programas={"ufw"}, respuestas={("ufw", "status"): ok("Status: inactive\n")})
        self.assertEqual(salud.cortafuegos(e.ctx).estado, salud.MAL)
        e = self.escenario(programas={"firewall-cmd"}, respuestas={("firewall-cmd",): ok("running\n")})
        self.assertEqual(salud.cortafuegos(e.ctx).estado, salud.BIEN)
        e = self.escenario()
        self.assertEqual(salud.cortafuegos(e.ctx).estado, salud.AVISO)

    def test_actualizaciones_automaticas(self):
        e = self.escenario(programas={"systemctl"}, respuestas={("systemctl", "is-enabled", "aldia.timer"): ok("enabled\n")})
        self.assertEqual(salud.actualizaciones_automaticas(e.ctx).estado, salud.BIEN)
        e = self.escenario(programas={"unattended-upgrade"})
        carpeta = e.raiz / "etc/apt/apt.conf.d"
        carpeta.mkdir(parents=True)
        (carpeta / "20auto-upgrades").write_text('APT::Periodic::Update-Package-Lists "1";\n'
                                                 'APT::Periodic::Unattended-Upgrade "1";\n')
        self.assertEqual(salud.actualizaciones_automaticas(e.ctx).estado, salud.BIEN)
        e = self.escenario()
        self.assertEqual(salud.actualizaciones_automaticas(e.ctx).estado, salud.AVISO)

    def test_arranque_seguro(self):
        e = self.escenario()
        self.assertEqual(salud.arranque_seguro(e.ctx).estado, salud.DESCONOCIDO)
        variable = e.raiz / salud.VARIABLE_SECURE_BOOT
        variable.parent.mkdir(parents=True)
        variable.write_bytes(b"\x06\x00\x00\x00\x01")
        self.assertEqual(salud.arranque_seguro(e.ctx).estado, salud.BIEN)
        variable.write_bytes(b"\x06\x00\x00\x00\x00")
        self.assertEqual(salud.arranque_seguro(e.ctx).estado, salud.AVISO)

    def test_cifrado(self):
        e = self.escenario(programas={"findmnt", "lsblk"}, respuestas={
            ("findmnt",): ok("/dev/mapper/luks-1234[/@]\n"), ("lsblk",): ok("crypt\npart\ndisk\n")})
        self.assertEqual(salud.cifrado(e.ctx).estado, salud.BIEN)
        self.assertEqual(e.ejecutor.lanzados("lsblk")[0][-1], "/dev/mapper/luks-1234")
        e = self.escenario(programas={"findmnt", "lsblk"}, respuestas={
            ("findmnt",): ok("/dev/nvme0n1p2\n"), ("lsblk",): ok("part\ndisk\n")})
        self.assertEqual(salud.cifrado(e.ctx).estado, salud.AVISO)

    def test_reinicio_por_kernel_desinstalado(self):
        e = self.escenario()
        e.ctx.kernel = "6.8.0-40-generic"
        self.assertEqual(salud.reinicio(e.ctx).estado, salud.AVISO)

    def test_mostrar(self):
        e = self.escenario(programas={"ss"}, respuestas={("ss",): ok(fixture("ss-tulpn.txt"))})
        salud.mostrar(e.ctx, *salud.comprobar(e.ctx))
        self.assertIn("de 8 bien", e.texto)
        self.assertIn("smbd", e.texto)


if __name__ == "__main__":
    unittest.main()
