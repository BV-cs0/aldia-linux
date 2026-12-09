import unittest

from helpers import Caso, fixture, ok

from aldia_linux.gestores import Apt, Dnf, ErrorGestor, Firmware, Flatpak, Pacman, Pendiente, Snap, Zypper
from aldia_linux.gestores import apt, dnf, otros, pacman, zypper


class PruebaApt(Caso):
    def test_lee_la_simulacion_de_ubuntu(self):
        pendientes = apt.parsear(fixture("apt-simulacion.txt"))
        self.assertEqual([p.nombre for p in pendientes],
                         ["linux-image-6.8.0-52-generic", "libssl3t64", "openssl", "tzdata"])
        nuevo, libssl, _, tzdata = pendientes
        self.assertEqual(nuevo.actual, "")
        self.assertEqual((libssl.actual, libssl.disponible), ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5"))
        self.assertTrue(libssl.seguridad)
        self.assertFalse(tzdata.seguridad)

    def test_reconoce_el_repositorio_de_seguridad_de_debian(self):
        libc6, libc_bin = apt.parsear(fixture("apt-simulacion-debian.txt"))
        self.assertTrue(libc6.seguridad)
        self.assertFalse(libc_bin.seguridad)

    def test_sin_excluidos_actualiza_todo_sin_desinstalar(self):
        e = self.escenario()
        comandos = Apt(e.ctx).comandos([Pendiente("apt", "openssl", "1", "2")], [])
        self.assertEqual(comandos[0][-2:], ["upgrade", "--with-new-pkgs"])
        self.assertIn("Dpkg::Options::=--force-confold", comandos[0])
        self.assertNotIn("dist-upgrade", comandos[0])

    def test_con_excluidos_solo_actualiza_los_elegidos(self):
        e = self.escenario()
        incluidos = [Pendiente("apt", "openssl", "1", "2"), Pendiente("apt", "linux-image-x", "", "3")]
        comandos = Apt(e.ctx).comandos(incluidos, [Pendiente("apt", "tzdata", "1", "2")])
        self.assertEqual(comandos[0][-3:], ["install", "--only-upgrade", "openssl"])

    def test_listar_usa_la_simulacion(self):
        e = self.escenario(respuestas={("apt-get", "-s"): ok(fixture("apt-simulacion.txt"))})
        self.assertEqual(len(Apt(e.ctx).listar()), 4)
        self.assertIn("-s", e.ejecutor.llamadas[0])

    def test_error_de_apt(self):
        e = self.escenario(respuestas={("apt-get",): ok("", 100, "E: Could not open lock file")})
        with self.assertRaises(ErrorGestor) as cm:
            Apt(e.ctx).listar()
        self.assertIn("Could not open lock file", str(cm.exception))


class PruebaDnf(Caso):
    def test_check_update_con_filas_partidas_y_obsoletos(self):
        pendientes = dnf.parsear_check_update(fixture("dnf-check-update.txt"))
        self.assertEqual([p.nombre for p in pendientes],
                         ["kernel", "openssl", "openssl-libs", "texlive-collection-fontsrecommended"])
        self.assertEqual(pendientes[1].disponible, "1:3.2.2-9.fc41")

    def test_avisos_de_dnf4_y_dnf5(self):
        for nombre in ("dnf4-updateinfo.txt", "dnf5-updateinfo.txt"):
            avisos = dnf.parsear_avisos(fixture(nombre))
            self.assertEqual(avisos["kernel"], [("CVE-2024-50264", "Important")], nombre)
            self.assertIn(("CVE-2024-9143", "Moderate"), avisos["openssl-libs"])
            self.assertNotIn("Name", avisos)

    def test_listar_marca_las_de_seguridad(self):
        e = self.escenario(respuestas={("dnf", "-q", "check-update"): ok(fixture("dnf-check-update.txt"), 100),
                                  ("dnf", "-q", "updateinfo"): ok(fixture("dnf4-updateinfo.txt"))})
        seguridad = {p.nombre: p.seguridad for p in Dnf(e.ctx).listar()}
        self.assertTrue(seguridad["kernel"])
        self.assertFalse(seguridad["texlive-collection-fontsrecommended"])

    def test_codigo_1_es_error(self):
        e = self.escenario(respuestas={("dnf",): ok("", 1, "Error: Failed to download metadata")})
        with self.assertRaises(ErrorGestor):
            Dnf(e.ctx).listar()

    def test_excluidos(self):
        e = self.escenario()
        comandos = Dnf(e.ctx).comandos([], [Pendiente("dnf", "kernel")])
        self.assertEqual(comandos, [["dnf", "-y", "upgrade", "--exclude=kernel"]])


class PruebaPacman(Caso):
    def test_checkupdates(self):
        pendientes = pacman.parsear(fixture("checkupdates.txt"))
        self.assertEqual([(p.nombre, p.actual, p.disponible) for p in pendientes],
                         [("linux", "6.12.1.arch1-1", "6.12.4.arch1-1"), ("openssl", "3.4.0-1", "3.4.0-2")])

    def test_ignora_los_paquetes_ignorados(self):
        self.assertEqual([p.nombre for p in pacman.parsear(fixture("pacman-qu.txt"))], ["linux"])

    def test_sin_actualizaciones(self):
        e = self.escenario(programas={"checkupdates"}, respuestas={("checkupdates",): ok("", 2)})
        self.assertEqual(Pacman(e.ctx).listar(), [])

    def test_sin_checkupdates_avisa(self):
        e = self.escenario(respuestas={("pacman", "-Qu"): ok(fixture("checkupdates.txt"))})
        g = Pacman(e.ctx)
        self.assertEqual(len(g.listar()), 2)
        self.assertTrue(g.avisos)

    def test_comandos(self):
        e = self.escenario()
        self.assertEqual(Pacman(e.ctx).comandos([], [Pendiente("pacman", "linux"), Pendiente("pacman", "mesa")]),
                         [["pacman", "-Syu", "--noconfirm", "--ignore", "linux,mesa"]])

    def test_vercmp_como_libalpm(self):
        casos = [("1.0a", "1.0", -1), ("1.0", "1.0.1", -1), ("1.0.a", "1.0", 1), ("1:1.0", "2.0", 1),
                 ("1.0-1", "1.0-2", -1), ("6.12.1.arch1-1", "6.12.4.arch1-1", -1), ("1.0", "1.0", 0),
                 ("1.0rc1", "1.0", -1), ("1.10", "1.9", 1), ("1.0-1", "1.0", 0), ("2.0-1", "1.99-5", 1)]
        for a, b, esperado in casos:
            self.assertEqual(pacman.vercmp(a, b), esperado, (a, b))
            self.assertEqual(pacman.vercmp(b, a), -esperado, (b, a))


class PruebaZypper(Caso):
    def test_actualizaciones(self):
        pendientes = zypper.parsear_actualizaciones(fixture("zypper-list-updates.xml"))
        self.assertEqual([p.nombre for p in pendientes], ["openssl-3", "vim"])
        self.assertEqual(pendientes[0].actual, "3.1.4-150600.5.12.1")
        self.assertEqual(pendientes[0].origen, "repo-sle-update")

    def test_parches_de_seguridad(self):
        parche, = zypper.parsear_parches(fixture("zypper-list-patches.xml"))
        self.assertEqual(parche.cves, ("CVE-2024-9143",))
        self.assertEqual(parche.severidad, "important")

    def test_xml_roto(self):
        with self.assertRaises(ErrorGestor):
            zypper.parsear_actualizaciones("<stream><update")

    def test_leap_y_tumbleweed(self):
        leap = self.escenario(os_release={"ID": "opensuse-leap"})
        self.assertIn("update", Zypper(leap.ctx).comandos([], [])[0])
        tw = self.escenario(os_release={"ID": "opensuse-tumbleweed"})
        self.assertIn("dup", Zypper(tw.ctx).comandos([], [])[0])
        with self.assertRaises(ErrorGestor):
            Zypper(tw.ctx).comandos([], [Pendiente("zypper", "vim")])

    def test_codigos_informativos_no_son_error(self):
        e = self.escenario(os_release={"ID": "opensuse-leap"})
        g = Zypper(e.ctx)
        self.assertTrue(g.correcto(ok("", 102)))
        self.assertTrue(g.pide_reinicio(ok("", 102)))
        self.assertFalse(g.correcto(ok("", 4)))


class PruebaOtros(Caso):
    def test_flatpak(self):
        pendientes = otros.parsear_flatpak("Application ID\tVersion\tBranch\tOrigin\n" + fixture("flatpak-remote-ls.txt"))
        self.assertEqual([p.nombre for p in pendientes], ["org.mozilla.firefox", "org.freedesktop.Platform.GL.default"])
        self.assertEqual(pendientes[1].disponible, "24.3.0")

    def test_flatpak_solo_el_sistema(self):
        e = self.escenario()
        g = Flatpak(e.ctx)
        self.assertIn("--system", g.comandos([], [])[0])
        self.assertEqual(g.comandos([Pendiente("flatpak", "org.a.B")], [Pendiente("flatpak", "org.c.D")])[0][-1],
                         "org.a.B")

    def test_snap(self):
        pendientes = otros.parsear_snap(fixture("snap-refresh-list.txt"))
        self.assertEqual([(p.nombre, p.disponible) for p in pendientes], [("firefox", "133.0-2"), ("core22", "20241119")])
        self.assertEqual(otros.parsear_snap(""), [])
        e = self.escenario()
        self.assertEqual(Snap(e.ctx).comandos([Pendiente("snap", "core22")], [Pendiente("snap", "firefox")]),
                         [["snap", "refresh", "core22"]])

    def test_fwupd(self):
        uno, = otros.parsear_fwupd(fixture("fwupd-get-updates.json"))
        self.assertEqual((uno.nombre, uno.actual, uno.disponible), ("UEFI dbx", "371", "377"))
        self.assertEqual(uno.id, "362301da643102b9f38477387e2193e57abaa590")

    def test_fwupd_sin_actualizaciones(self):
        e = self.escenario(respuestas={("fwupdmgr", "get-updates"): ok("No updates available", 2)})
        self.assertEqual(Firmware(e.ctx).listar(), [])

    def test_fwupd_nunca_reinicia(self):
        e = self.escenario()
        comando, = Firmware(e.ctx).comandos([], [])
        self.assertIn("--no-reboot-check", comando)
        self.assertNotIn("--force", comando)


if __name__ == "__main__":
    unittest.main()
