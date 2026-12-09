import unittest

from helpers import Caso, HttpFalso, fixture, ok

from aldia_linux import vulnerabilidades as v
from aldia_linux.vulnerabilidades import Hallazgo

DPKG = "libssl3t64\topenssl\t3.0.13-0ubuntu3.4\nopenssl\topenssl\t3.0.13-0ubuntu3.4\n" \
       "linux-image-6.8.0-52-generic\tlinux-signed\t6.8.0-52.53\n"
KEV = {"vulnerabilities": [{"cveID": "CVE-2024-0001", "knownRansomwareCampaignUse": "Known"},
                           {"cveID": "CVE-2023-9999", "knownRansomwareCampaignUse": "Unknown"}]}


def osv(url, datos):
    import json
    consultas = json.loads(datos)["queries"]
    resultados = []
    for c in consultas:
        if c["package"]["name"] == "openssl":
            resultados.append({"vulns": [{"id": "UBUNTU-CVE-2024-0001"}, {"id": "UBUNTU-CVE-2024-0002"},
                                         {"id": "USN-7000-1"}]})
        else:
            resultados.append({})
    return {"results": resultados}


def epss(url, datos):
    cves = url.split("cve=")[1].split(",")
    return {"data": [{"cve": c, "epss": "0.25" if c == "CVE-2024-0002" else "0.001"} for c in cves]}


class PruebaEcosistema(unittest.TestCase):
    def test_distribuciones(self):
        casos = [({"ID": "ubuntu", "VERSION_ID": "24.04"}, "Ubuntu:24.04:LTS"),
                 ({"ID": "ubuntu", "VERSION_ID": "24.10"}, "Ubuntu:24.10"),
                 ({"ID": "debian", "VERSION_ID": "12"}, "Debian:12"),
                 ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian", "VERSION_ID": "22", "UBUNTU_CODENAME": "noble"},
                  "Ubuntu:24.04:LTS"),
                 ({"ID": "raspbian", "ID_LIKE": "debian", "VERSION_CODENAME": "bookworm"}, "Debian:12"),
                 ({"ID": "fedora", "VERSION_ID": "41"}, None),
                 ({"ID": "debian"}, None)]
        for osr, esperado in casos:
            self.assertEqual(v.ecosistema_osv(osr), esperado, osr)


class PruebaRiesgo(unittest.TestCase):
    def test_niveles(self):
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x", kev=True, severidad="baja")), "Crítico")
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x", severidad="crítica")), "Crítico")
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x", epss=0.2)), "Alto")
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x", severidad="alta")), "Alto")
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x")), "Medio")
        self.assertEqual(v.calcular_riesgo(Hallazgo("apt", "x", severidad="baja")), "Bajo")

    def test_enriquecer_ordena_por_riesgo(self):
        hallazgos = [Hallazgo("dnf", "a", cves=["CVE-2023-9999"]), Hallazgo("dnf", "b", cves=["CVE-2024-0001"]),
                     Hallazgo("dnf", "c", severidad="baja")]
        resultado = v.enriquecer(hallazgos, {"CVE-2024-0001": True, "CVE-2023-9999": False}, {})
        self.assertEqual([(h.paquete, h.riesgo) for h in resultado], [("a", "Crítico"), ("b", "Crítico"), ("c", "Bajo")])
        self.assertTrue(resultado[1].ransomware)
        self.assertFalse(resultado[0].ransomware)


class PruebaArch(unittest.TestCase):
    def test_cruza_avisos_con_lo_instalado(self):
        grupos = [
            {"packages": ["openssl"], "status": "Fixed", "severity": "High", "affected": "3.4.0-1",
             "fixed": "3.4.0-2", "issues": ["CVE-2024-1001"]},
            {"packages": ["vim"], "status": "Fixed", "severity": "Medium", "affected": "9.0-1", "fixed": "9.1-1",
             "issues": ["CVE-2024-1002"]},
            {"packages": ["libtiff"], "status": "Vulnerable", "severity": "Low", "affected": "4.4.0-1", "fixed": None,
             "issues": ["CVE-2024-1003"]},
            {"packages": ["curl"], "status": "Not affected", "fixed": None, "issues": ["CVE-2024-1004"]},
            {"packages": ["no-instalado"], "status": "Vulnerable", "fixed": None, "issues": ["CVE-2024-1005"]},
        ]
        instalados = {"openssl": "3.4.0-1", "vim": "9.1-1", "libtiff": "4.5.0-1", "curl": "8.0-1"}
        resultado = {h.paquete: h for h in v.evaluar_arch(grupos, instalados)}
        self.assertEqual(sorted(resultado), ["libtiff", "openssl"])
        self.assertTrue(resultado["openssl"].parche)
        self.assertEqual(resultado["openssl"].severidad, "alta")
        self.assertFalse(resultado["libtiff"].parche)
        self.assertEqual(resultado["openssl"].cves, ["CVE-2024-1001"])

    def test_correccion_en_pruebas_no_es_un_parche(self):
        grupos = [{"packages": ["x"], "status": "Testing", "fixed": "2-1", "issues": ["CVE-2024-1006"]}]
        hallazgo, = v.evaluar_arch(grupos, {"x": "1-1"})
        self.assertFalse(hallazgo.parche)


class PruebaAnalizar(Caso):
    def ubuntu(self, http):
        return self.escenario(programas={"apt-get", "dpkg-query"}, http=http, respuestas={
            ("apt-get", "-s"): ok(fixture("apt-simulacion.txt")), ("dpkg-query",): ok(DPKG)})

    def test_ubuntu_con_osv_kev_y_epss(self):
        http = HttpFalso({v.URL_OSV: osv, v.URL_KEV: KEV, v.URL_EPSS: epss})
        e = self.ubuntu(http)
        informe = v.analizar(e.ctx)
        self.assertEqual(informe.revisados, 3)
        por_paquete = {h.paquete: h for h in informe.hallazgos}
        self.assertEqual(sorted(por_paquete), ["linux-signed", "openssl"])
        openssl = por_paquete["openssl"]
        self.assertEqual(openssl.cves, ["CVE-2024-0001", "CVE-2024-0002"])
        self.assertEqual((openssl.riesgo, openssl.kev, openssl.ransomware, openssl.epss), ("Crítico", True, True, 0.25))
        self.assertEqual(por_paquete["linux-signed"].riesgo, "Medio")
        consulta = http.peticiones[0][1]["queries"]
        self.assertEqual(len(consulta), 2)  # libssl3t64 y openssl comparten paquete fuente
        self.assertIn({"package": {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"},
                       "version": "3.0.13-0ubuntu3.4"}, consulta)

    def test_dpkg_query_no_recibe_opciones(self):
        e = self.ubuntu(HttpFalso(fallar=True))
        v.analizar(e.ctx)
        dpkg, = e.ejecutor.lanzados("dpkg-query")
        self.assertEqual(dpkg[4], "--")
        self.assertTrue(all(not n.startswith("-") for n in dpkg[5:]))

    def test_la_cache_evita_repetir_consultas(self):
        http = HttpFalso({v.URL_OSV: osv, v.URL_KEV: KEV, v.URL_EPSS: epss})
        e = self.ubuntu(http)
        v.analizar(e.ctx)
        antes = len(http.peticiones)
        v.analizar(e.ctx)
        self.assertEqual(len(http.peticiones) - antes, 1)  # solo OSV, que depende de lo pendiente

    def test_sin_conexion_no_falla(self):
        e = self.ubuntu(HttpFalso(fallar=True))
        informe = v.analizar(e.ctx)
        self.assertEqual(len(informe.hallazgos), 2)
        self.assertTrue(any("OSV" in a for a in informe.avisos))
        v.mostrar(e.ctx, informe)
        self.assertIn("Revisados 3 elementos", e.texto)

    def test_fedora(self):
        e = self.escenario(programas={"dnf"}, os_release={"ID": "fedora", "VERSION_ID": "41"},
                           http=HttpFalso({v.URL_KEV: {"vulnerabilities": []}, v.URL_EPSS: epss}),
                           respuestas={("dnf", "-q", "updateinfo"): ok(fixture("dnf4-updateinfo.txt"))})
        informe = v.analizar(e.ctx)
        por_paquete = {h.paquete: h.riesgo for h in informe.hallazgos}
        self.assertEqual(por_paquete, {"kernel": "Alto", "openssl": "Medio", "openssl-libs": "Medio"})

    def test_opensuse(self):
        e = self.escenario(programas={"zypper"}, os_release={"ID": "opensuse-leap"},
                           http=HttpFalso({v.URL_KEV: {"vulnerabilities": []}, v.URL_EPSS: epss}),
                           respuestas={("zypper", "--non-interactive", "--xmlout", "list-patches"):
                                       ok(fixture("zypper-list-patches.xml"))})
        hallazgo, = v.analizar(e.ctx).hallazgos
        self.assertEqual((hallazgo.paquete, hallazgo.riesgo), ("openSUSE-SLE-15.6-2024-4251", "Alto"))


if __name__ == "__main__":
    unittest.main()
