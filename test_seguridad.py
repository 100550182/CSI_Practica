
import os, sqlite3, tempfile, unittest, datetime, gc, logging
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from encriptado_de_mensajes import ServidorBilletes, ClienteTerminal, RSA_PADDING
from autoridad_certificadora import AutoridadCertificadora
from firma_billetes import GestorClavesFirma
from autenticacion import Autenticador

#Activar el soporte de colores en windows
os.system("")

class Color:
    ROJO = "\033[91m"
    VERDE = "\033[92m"
    AMARILLO = "\033[93m"
    MORADO_CLARO = "\033[95m"
    CIAN = "\033[96m"
    NEGRITA = "\033[1m"
    RESET = "\033[0m"

class FormateadorColor(logging.Formatter):
    COLORES = {
        logging.DEBUG: Color.CIAN,
        logging.INFO: Color.VERDE,
        logging.WARNING: Color.AMARILLO,
        logging.ERROR: Color.ROJO,
        logging.CRITICAL: Color.ROJO + Color.NEGRITA,
    }
    def format(self, record):
        color = self.COLORES.get(record.levelno, Color.RESET)
        mensaje = super().format(record)
        return f"{color}{mensaje}{Color.RESET}"

handler = logging.StreamHandler()
handler.setFormatter(FormateadorColor("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)

class PruebasSeguridad(unittest.TestCase):
    """Batería de pruebas de calidad y seguridad criptográfica (CP-01 a CP-14)."""
    def setUp(self):
        """Crea un entorno limpio y aislado en disco antes de cada caso de prueba."""
        os.environ["TREN_CA_KEY_PWD"] = "test_ca_pwd_2026"
        os.environ["TREN_SERVER_KEY_PWD"] = "test_server_pwd_2026"
        os.environ["TREN_SIGN_KEY_PWD"] = "test_sign_pwd_2026"

        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = self.temp_dir.name

        #Rutas temporales para no alterar los archivos de producción
        self.db_path = os.path.join(self.base, "test_db.db")
        self.ca_priv = os.path.join(self.base, "test_ca_priv.pem")
        self.ca_cert = os.path.join(self.base, "test_ca_cert.pem")
        self.server_priv = os.path.join(self.base, "test_server_priv.pem")
        self.server_pub = os.path.join(self.base, "test_server_pub.pem")
        self.server_cert = os.path.join(self.base, "test_server_cert.pem")
        self.sign_priv = os.path.join(self.base, "test_sign_priv.pem")
        self.sign_pub = os.path.join(self.base, "test_sign_pub.pem")

        #Iniciar la CA y el servidor en el entorno temporal
        self.ca = AutoridadCertificadora(priv_file=self.ca_priv, cert_file=self.ca_cert)
        self.servidor = ServidorBilletes(
            db_file=self.db_path,
            priv_file=self.server_priv,
            pub_file=self.server_pub,
        )

        #Reconfigurar las firmas
        self.servidor.gestor_firma = GestorClavesFirma(
            priv_file=self.sign_priv, pub_file=self.sign_pub
        )
        self.servidor.gestor_firma.inicializar()
        self.servidor.firmador.gestor_claves = self.servidor.gestor_firma

        #Re-firmar los billetes de prueba
        conn = sqlite3.connect(self.db_path)
        conn.execute("DELETE FROM billetes")
        conn.commit()
        conn.close()
        self.servidor._iniciar_db()

        #Emitir certificad válido del servidor y preparar al cliente
        self.ca.emitir_certificado_servidor(self.server_pub, self.server_cert, "Avecrypt.com")
        self.cliente = ClienteTerminal(
            ca_cert_file=self.ca_cert,
            server_cert_file=self.server_cert,
            dominio_esperado="Avecrypt.com",
        )
        self.cliente.firmador.gestor_claves = self.servidor.gestor_firma

        #Preparar Autenticador
        self.auth = Autenticador(db_path=self.db_path, rounds=12)

    def tearDown(self):
        """Elimina todos los archivos temporales al finalizar cada prueba."""
        print(f"{Color.MORADO_CLARO}FIN DEL TEST{Color.RESET}")
        self.servidor = None
        self.cliente = None
        self.auth = None
        gc.collect()
        self.temp_dir.cleanup()
    #=============================================================================
    #Test
    #=============================================================================
    def test_cp01(self):
        """CP-01: Comunicación híbrida completa y verificación de firma ECDSA válidas."""
        billetes = self.cliente.consultar_billetes(self.servidor, "000003")
        self.assertEqual(len(billetes), 2)
        self.assertEqual(billetes[0]["origen"],"Madrid")

    def test_cp02(self):
        """CP-02: Manipulación directa de un campo del billete en SQLite (Tampering)."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE billetes SET destino = 'París' WHERE id_usuario = '000003' AND origen = 'Madrid'"
            )

        billetes = self.cliente.consultar_billetes(self.servidor, "000003")
        # El billete manipulado debe ser descartado; solo queda 1 válido de los 2 originales
        self.assertEqual(len(billetes), 1)
        self.assertNotEqual(billetes[0]["destino"], "París")

    def test_cp03(self):
        """CP-03: Inyección de billetes falsos en BD sin firma (NULL) o con bytes aleatorios."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO billetes (id_usuario, hora_salida, origen, destino, duracion, firma) "
                "VALUES ('000099', '12:00', 'Madrid', 'Londres', '2h 00m', NULL)"
            )
            conn.execute(
                "INSERT INTO billetes (id_usuario, hora_salida, origen, destino, duracion, firma) "
                "VALUES ('000099', '14:00', 'Madrid', 'Berlín', '3h 00m', ?)",
                (os.urandom(64),),
            )

        billetes = self.cliente.consultar_billetes(self.servidor, "000099")
        self.assertEqual(len(billetes), 0)

    def test_cp04(self):
        """CP-04: Rechazo de certificado X.509 fuera de su periodo de validez."""
        cert_caducado = os.path.join(self.base, "cert_caducado.pem")
        with open(self.ca_priv, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=self.ca._obtener_password())
        with open(self.server_pub, "rb") as f:
            srv_pub_key = serialization.load_pem_public_key(f.read())

        ayer = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
        expirado = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)

        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Avecrypt.com")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA Confiable")]))
            .public_key(srv_pub_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(ayer)
            .not_valid_after(expirado)
            .sign(ca_key, hashes.SHA256())
        )
        with open(cert_caducado, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

        self.cliente.server_cert_file = cert_caducado
        with self.assertRaises(ValueError):
            self.cliente._validar_certificado_servidor()

    def test_cp05(self):
        """CP-05: Rechazo de certificado válido emitido para otro dominio (Suplantación CN)."""
        cert_falso_cn = os.path.join(self.base, "cert_otro_cn.pem")
        self.ca.emitir_certificado_servidor(self.server_pub, cert_falso_cn, "ServidorAtacante.com")

        self.cliente.server_cert_file = cert_falso_cn
        with self.assertRaises(ValueError):
            self.cliente._validar_certificado_servidor()

    def test_cp06(self):
        """CP-06: Rechazo de certificado firmado por una CA pirata (Ataque MitM)."""
        ca_pirata = AutoridadCertificadora(
            priv_file=os.path.join(self.base, "pirata_priv.pem"),
            cert_file=os.path.join(self.base, "pirata_cert.pem"),
        )
        cert_mitm = os.path.join(self.base, "cert_mitm.pem")
        ca_pirata.emitir_certificado_servidor(self.server_pub, cert_mitm, "Avecrypt.com")

        self.cliente.server_cert_file = cert_mitm
        with self.assertRaises(InvalidSignature):
            self.cliente._validar_certificado_servidor()

    def test_cp07(self):
        """CP-07: Clave AES cifrada con una clave pública RSA distinta a la del servidor."""
        clave_ajena = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        _, clave_cifrada_erronea = self.cliente._preparar_sesion(clave_ajena)

        with self.assertRaises(ValueError):
            self.servidor.atender_peticion_billetes(clave_cifrada_erronea, "000003")

    def test_cp08(self):
        """CP-08: Alteración de un byte en la clave simétrica cifrada con RSA-OAEP."""
        pub_key = self.cliente._validar_certificado_servidor()
        _, clave_cifrada = self.cliente._preparar_sesion(pub_key)

        # Invertir el último byte del bloque cifrado RSA
        corrupta = bytearray(clave_cifrada)
        corrupta[-1] ^= 0xFF

        with self.assertRaises(ValueError):
            self.servidor.atender_peticion_billetes(bytes(corrupta), "000003")

    def test_cp09(self):
        """CP-09: Manipulación del mensaje cifrado en tránsito (Fallo de Tag AES-GCM)."""
        pub_key = self.cliente._validar_certificado_servidor()
        sym_key, clave_cifrada = self.cliente._preparar_sesion(pub_key)
        nonce, ciphertext = self.servidor.atender_peticion_billetes(clave_cifrada, "000003")

        # Alterar el primer byte del mensaje cifrado
        ciphertext_alterado = bytearray(ciphertext)
        ciphertext_alterado[0] ^= 0x01

        with self.assertRaises(InvalidTag):
            self.cliente._descifrar_respuesta(sym_key, nonce, bytes(ciphertext_alterado))
            
    def test_cp10(self):
        """CP-10: Imposibilidad de descifrar clave privada .pem con contraseña errónea."""
        os.environ["VAR_INTRUSO_TEST"] = "PasswordIncorrecta123!"

        try:
            gestor_intruso = GestorClavesFirma(
                priv_file=self.sign_priv,
                pub_file=self.sign_pub,
                env_var="VAR_INTRUSO_TEST",
            )
            clave_cargada = gestor_intruso.cargar_privada()
            self.assertIsNone(clave_cargada) 
        finally:
            os.environ.pop("VAR_INTRUSO_TEST", None)

    def test_cp11(self):
        """CP-11: Dos usuarios con la misma contraseña generan hashes bcrypt distintos (salt único)."""
        id1 = self.auth.registrar("ClaveSegura123")
        id2 = self.auth.registrar("ClaveSegura123")

        self.assertIsNotNone(id1)
        self.assertIsNotNone(id2)

        hash1 = self.auth.repositorio.obtener_hash(id1)
        hash2 = self.auth.repositorio.obtener_hash(id2)

        logging.info(f"[TEST CP-11] Hash usuario {id1}: {hash1}")
        logging.info(f"[TEST CP-11] Hash usuario {id2}: {hash2}")

        # No se almacena en texto plano, usa formato bcrypt ($2b$12$) y los salts difieren
        self.assertNotEqual(hash1, "ClaveSegura123")
        self.assertTrue(hash1.startswith("$2b$12$"))
        self.assertNotEqual(hash1, hash2)  

    def test_cp12(self):
        """CP-12: Bloqueo de contraseñas que incumplen la política de robustez."""
        self.assertIsNone(self.auth.registrar("Hola12"))         # Menos de 8 caracteres
        self.assertIsNone(self.auth.registrar("holamundo123"))   # Sin mayúscula
        self.assertIsNone(self.auth.registrar("HolaMundo"))      # Sin número

    def test_cp13(self):
        """CP-13: Verificación criptográfica bcrypt ante credenciales válidas, erróneas o inexistentes."""
        uid = self.auth.registrar("PasswordValida99")
        self.assertTrue(self.auth.autenticar(uid, "PasswordValida99"))
        self.assertFalse(self.auth.autenticar(uid, "PasswordIncorrecta99"))
        self.assertFalse(self.auth.autenticar("999999", "PasswordValida99"))

    def test_cp14(self):
        """CP-14: Rotación de hash en cambio de clave y revocación inmediata de la contraseña previa."""
        uid = self.auth.registrar("Inicial2026")
        # Fallo si las contraseñas actuales no coinciden
        self.assertFalse(self.auth.cambiar_contrasena(uid, "Inicial2026", "Otra2026", "NuevaClave2026"))
        # Cambio correcto
        self.assertTrue(self.auth.cambiar_contrasena(uid, "Inicial2026", "Inicial2026", "NuevaClave2026"))
        self.assertFalse(self.auth.autenticar(uid, "Inicial2026"))
        self.assertTrue(self.auth.autenticar(uid, "NuevaClave2026"))
        
class ResultadoTestColor(unittest.TextTestResult):
    """Formatea con colores ANSI los encabezados y resultados de cada test."""
    def startTest(self, test):
        super(unittest.TextTestResult, self).startTest(test)
        if self.showAll:
            descripcion = test.shortDescription() or str(test)
            self.stream.writeln(f"\n{Color.CIAN}{Color.NEGRITA}▶ {descripcion}{Color.RESET}")
            self.stream.flush()

    def addSuccess(self, test):
        super(unittest.TextTestResult, self).addSuccess(test)
        if self.showAll:
            self.stream.writeln(f"{Color.CIAN}{Color.NEGRITA}✔ TEST SUPERADO (OK){Color.RESET}")
            self.stream.flush()

    def addFailure(self, test, err):
        super(unittest.TextTestResult, self).addFailure(test, err)
        if self.showAll:
            self.stream.writeln(f"{Color.ROJO}{Color.NEGRITA}✘ TEST FALLIDO (FAIL){Color.RESET}")
            self.stream.flush()

    def addError(self, test, err):
        super(unittest.TextTestResult, self).addError(test, err)
        if self.showAll:
            self.stream.writeln(f"{Color.ROJO}{Color.NEGRITA}✘ ERROR DE EJECUCIÓN (ERROR){Color.RESET}")
            self.stream.flush()


class RunnerColor(unittest.TextTestRunner):
    resultclass = ResultadoTestColor

if __name__ == "__main__":
    unittest.main(testRunner=RunnerColor(verbosity=2))
