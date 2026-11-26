
import os, json, sqlite3, logging, datetime
from cryptography import x509
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
#Para la firma
from firma_billetes import GestorClavesFirma, FirmadorBilletes

#Configuración de los logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
#Esquema de padding para RSA, (OAEP)
RSA_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
# Generación de claves (Servidores centrales)
RSA_KEY_SIZE = 2048
AES_KEY_BITS = 128
#==============================================================================
#Clase autoriadad Certificadora
#==============================================================================
class AutoridadCertificadora:
    def __init__(self, 
                priv_file: str = "ca_privada.pem", 
                cert_file: str = "ca_certificado.pem", 
                password: bytes = b"ClaveMaestraCA2026!"):
        self.priv_file = priv_file
        self.cert_file = cert_file
        self._password = password
        self._iniciar_ca()

    def _iniciar_ca(self):
        #Generar el certificado autofirmado de la CA o encontrarlo
        if os.path.exists(self.priv_file) and os.path.exists(self.cert_file):
            logging.info("[PKI-CA] Clave y certificado raíz de la CA encontrados en disco.")
            return

        logging.info("[PKI-CA] Generando clave privada y certificado raíz autofirmado...")

        now = datetime.datetime.now(datetime.timezone.utc)
        #Certificado de la CA
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA Confiable")])
        ca_cert = x509.CertificateBuilder().subject_name(
            ca_name
        ).issuer_name(
            ca_name
        ).public_key(
            ca_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            now
        ).not_valid_after(
            now + datetime.timedelta(days=365)
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        ).sign(ca_key, hashes.SHA256())

        #Guardar la clave privada y el certificado de la CA 
        with open(self.priv_file, "wb") as f:
            f.write(ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(self._password)
            ))
        with open(self.cert_file, "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))


    def emitir_certificado_servidor(self, server_pub_file: str, server_cert_file: str, dominio: str = "Renfe.com"):
        if os.path.exists(server_cert_file):
            logging.info(f"[PKI-CA] Certificado '{server_cert_file}' ya existe en disco.")
            return
        #Cargar la clave privada y certificado de la CA, y la clave publica
        with open(self.priv_file, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=self._password)
        with open(self.cert_file, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        with open(server_pub_file, "rb") as f:
            server_pub_key = serialization.load_pem_public_key(f.read())

        #Certificado del servidor
        now = datetime.datetime.now(datetime.timezone.utc)
        server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dominio)])
        server_cert = x509.CertificateBuilder().subject_name(
            server_name
        ).issuer_name(
            ca_cert.subject
        ).public_key(
            server_pub_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            now
        ).not_valid_after(
            now + datetime.timedelta(days=365)
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        ).add_extension(
            x509.SubjectAlternativeName([x509.DNSName("Renfe.com")]), critical=False
        ).sign(ca_key, hashes.SHA256())

        #Guardar el certificado PEM
        with open(server_cert_file, "wb") as f:
            f.write(server_cert.public_bytes(serialization.Encoding.PEM))
        logging.info("[PKI] Certificados guardados correctamente en disco.")

#===================================================================================================================
# Clase Servidor Central
#===================================================================================================================
class ServidorBilletes:
    def __init__(self,
                 db_file: str = "DataBase.db",
                 priv_file: str = "clave_privada.pem",
                 pub_file: str = "clave_publica.pem", 
                 password: bytes = b"ClaveMaestraServidor2026!"
                 ):
        self.db_file = db_file
        self.priv_file = priv_file
        self.pub_file = pub_file
        self._password = password

        self.gestor_firma = GestorClavesFirma()
        self.firmador = FirmadorBilletes(self.gestor_firma)

        self._iniciar_claves()
        self.gestor_firma.inicializar()
        self._iniciar_db()  

    def _iniciar_claves(self):
        if os.path.exists(self.priv_file) and os.path.exists(self.pub_file):
            logging.info("[CLAVES] Par de claves RSA encontrado en disco.")
            return
        logging.info(f"[CLAVES] Generando nuevo par de claves RSA-{RSA_KEY_SIZE}...")

        private_key = rsa.generate_private_key(
        public_exponent = 65537,
        key_size = RSA_KEY_SIZE
        )
        public_key = private_key.public_key()

        #Serializar y guardar la clave privada
        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(self._password)
        )
        with open(self.priv_file, "wb") as f:
            f.write(pem_priv)
        #Serializar y guardar la clave pública 
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(self.pub_file, "wb") as f:
            f.write(pem_pub)

        logging.info(f"[CLAVES] Claves guardadas: '{self.priv_file}' (cifrada) y '{self.pub_file}'.")

    def _cargar_clave_privada(self):
        #El servidor puede descifrar su clave privada usando su contraseña
        with open(self.priv_file, "rb") as f:
            return serialization.load_pem_private_key(
                f.read(),
                password=self._password
            )
    def _iniciar_db(self):
        try:
            with sqlite3.connect(self.db_file) as conn:
                cursor = conn.cursor()
            # Creamos la tabla si no existe
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS billetes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        id_usuario CHAR(6) NOT NULL,
                        hora_salida TEXT,
                        origen TEXT,
                        destino TEXT,
                        duracion TEXT,
                        firma BLOB
                    )
                """)
                # Insertamos datos de prueba solo si la tabla está vacía
                cursor.execute("SELECT COUNT(*) FROM billetes")
                if cursor.fetchone()[0] == 0:
                    datos_prueba = [
                        ("000003", "08:30", "Madrid", "Barcelona", "2h 30m"),
                        ("000003", "18:15", "Barcelona", "Valencia", "3h 05m"),
                        ("000004", "10:00", "Sevilla", "Madrid", "2h 45m")
                    ]
                    
                    for uid, hora, orig, dest, dur in datos_prueba:
                        billete_dict = {
                        "id_usuario": uid, "hora_salida": hora,
                        "origen": orig, "destino": dest, "duracion": dur
                        }
                        firma = self.firmador.firmar(billete_dict)  #La inserción pasa por la función de firma para que la columna "firma" tenga valor

                        cursor.execute("""
                            INSERT INTO billetes (id_usuario, hora_salida, origen, destino, duracion, firma)
                            VALUES (?, ?, ?, ?, ?, ?)
                        """, (uid, hora, orig, dest, dur, firma))
        except sqlite3.Error as e:
            logging.error(f"[SERVIDOR-BD] Error al inicializar la base de datos: {e}")
    
    #Funciones criptograficas
    def _abrir_sesion(self, clave_cifrada: bytes):
        private_key = self._cargar_clave_privada()
        #Se descifra la clave simétrica utilizando la clave privada del servidor
        simetryc_key = private_key.decrypt(clave_cifrada, RSA_PADDING)
        logging.info(f"[SERVIDOR] Clave de sesión descifrada con RSA-{RSA_KEY_SIZE} (OAEP-SHA256).")
        return simetryc_key

    def _cifrar_respuesta(self, simetric_key: bytes, mensaje: bytes):
        #Cifrar los datos y autenticarlos mediante la clave simetrica
        cifrador = AESGCM(simetric_key)
        nonce = os.urandom(12)
        encriptado = cifrador.encrypt(nonce, mensaje, None)
        logging.info(f"[SERVIDOR] Respuesta cifrada y etiqueta de autenticación generada (AES-{AES_KEY_BITS}-GCM).")
        return nonce, encriptado 
    
    #Función para entrada pública
    def atender_peticion_billetes(self, clave_cifrada: bytes, id_cliente: str):
        #Desencriptar la clave simétrica
        try:
            simetryc_key = self._abrir_sesion(clave_cifrada)
        except ValueError:
            raise ValueError("Fallo al descifrar la clave simétrica del cliente.")
        
        #Consultar los billetes en la base de datos
        try:
            with sqlite3.connect(self.db_file) as conn:
                conn.row_factory = sqlite3.Row #Para que las filas se comporten como un diccionario
                cursor = conn.cursor()
                #Obtener todos los billetes de un usuario concreto
                cursor.execute("""
                    SELECT id, id_usuario, hora_salida, origen, destino, duracion, firma
                    FROM billetes 
                    WHERE id_usuario = ?
                    """, (id_cliente,))
                
                #Convertir las filas de sqlite en una lista de diccionarios
                lista_billetes = []
                for fila in cursor.fetchall():
                    b = dict(fila)
                    # La firma son bytes y JSON no los admite: la pasamos a hexadecimal
                    b["firma"] = b["firma"].hex() if b["firma"] else None
                    lista_billetes.append(b)

                #Preparar la respuesta del servidor
                if not lista_billetes:
                    payload = {
                        "status":"vacio",
                        "mensaje": "Este cliente no tiene billetes registrados."
                    }
                else:
                    payload = {
                        "status":"ok",
                        "billetes":lista_billetes
                    }
        except sqlite3.Error as e:
            logging.error(f"[SERVIDOR-BD] Error en consulta SQL: {e}")
            payload = {
                "status":"error",
                "mensaje": "Error interno al consultar la base de datos."
            }

        #Serializar la lista en un json de bytes para cifrar
        message = json.dumps(payload).encode("utf-8")
        #Cifrar respuesta antes de devolverla
        return self._cifrar_respuesta(simetryc_key, message)    
#=============================================================================================
#Clase cliente
#=============================================================================================
class ClienteTerminal:
    def __init__(self,
                 ca_cert_file: str = "ca_certificado.pem",
                 server_cert_file: str = "servidor_certificado.pem",
                 dominio_esperado: str = "Renfe.com"):
        
        self.ca_cert_file = ca_cert_file
        self.server_cert_file = server_cert_file
        self.dominio_esperado = dominio_esperado

        self.firmador = FirmadorBilletes()

    def _validar_certificado_servidor(self):
        #Cargar ambos certificados y validarlos para verificarlos
        with open(self.ca_cert_file, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        with open(self.server_cert_file, "rb") as f:
            server_cert = x509.load_pem_x509_certificate(f.read())

        #Verificar que el certificado del servidor fue hecho por la CA
        server_cert.verify_directly_issued_by(ca_cert)

        #Verificar periodo de validez
        now = datetime.datetime.now(datetime.timezone.utc)
        if not (server_cert.not_valid_before_utc <= now <= server_cert.not_valid_after_utc):
            raise ValueError("El certificado del servidor ha caducado o aún no es válido.")
        #Verificar la identidad
        cn = server_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        if cn != self.dominio_esperado:
            raise ValueError(f"Identidad no coincide: esperado '{self.dominio_esperado}', recibido '{cn}'.")
        
        logging.info(f"[Cliente] Certificado X.509 de '{cn}' verificado contra '{self.ca_cert_file}'.")
        return server_cert.public_key()
    
    def _preparar_sesion(self, server_public_key):
        #Generar la clave simétrica de la conexion
        simetryc_key = AESGCM.generate_key(bit_length=AES_KEY_BITS)
        logging.info(f"[Cliente]Clave simétrica efímera generada (AES-{AES_KEY_BITS}).")
        #Encriptar la clave simétrica con la clave publica del servidor
        clave_cifrada = server_public_key.encrypt(simetryc_key, RSA_PADDING)
        logging.info(f"[Cliente]Clave simétrica cifrada con RSA-{RSA_KEY_SIZE} (OAEP-SHA256).")
        return simetryc_key, clave_cifrada

    def _descifrar_respuesta(self, simetric_key: bytes, nonce: bytes, datos_cifrados: bytes):
        #Verificar el MAC y descifrar los datos
        descifrador = AESGCM(simetric_key)
        mensaje = descifrador.decrypt(nonce, datos_cifrados, None)
        logging.info(f"[Cliente]Integridad y autenticidad verificadas (Tag AES-{AES_KEY_BITS}-GCM válido).")
        return mensaje
    
    def consultar_billetes(self, servidor: ServidorBilletes, id_usuario: str):
        if not id_usuario or not id_usuario.strip():
            logging.warning("[Cliente]Error: Nombre de cliente no válido.")
            return []
        try:
            #Preparar la criptografía de la sesión
            public_key = self._validar_certificado_servidor()
            symetric_key, clave_cifrada = self._preparar_sesion(public_key)   

            #Consultar al servidor
            nonce, informacion = servidor.atender_peticion_billetes(clave_cifrada, id_usuario.strip())

            #Desencriptar la información recibida
            mensaje = self._descifrar_respuesta(symetric_key, nonce, informacion)
            respuesta = json.loads(mensaje.decode("utf-8"))
            
            #Interpretar la respuesta del servidor
            status = respuesta.get("status")
            if status == "ok":      # Verifica la firma de cada billete antes de aceptarlo
                billetes_validos = []
                for b in respuesta.get("billetes", []):
                    firma_hex = b.get("firma")
                    firma_bytes = bytes.fromhex(firma_hex) if firma_hex else b""
                    if self.firmador.verificar(b, firma_bytes):
                        billetes_validos.append(b)
                    else:
                        logging.error(f"[Cliente] Billete ID {b.get('id')} descartado por firma inválida.")
                return billetes_validos
            
            elif status == "vacio":
                logging.info(f"[Cliente]Aviso del servidor: {respuesta.get('mensaje')}")
                return []
            else:
                logging.error(f"[Cliente]Error del servidor: {respuesta.get('mensaje', 'Error desconocido')}")
                return []
        except InvalidSignature:
            logging.critical("[CLIENTE] ALERTA DE SEGURIDAD: El certificado del servidor no es auténtico.")
            return []
        except InvalidTag:
            logging.critical(f"[CLIENTE] FALLO DE AUTENTICACIÓN (AES-{AES_KEY_BITS}-GCM): "
                "La etiqueta MAC no coincide. Mensaje manipulado o clave incorrecta.")
            return []
        except Exception:
            logging.error("[Cliente]Error inesperado en la conexión.")
            return []

if __name__ == "__main__":
    # 1. Inicializar entidades
    ca = AutoridadCertificadora()
    servidor = ServidorBilletes()
    ca.emitir_certificado_servidor(servidor.pub_file, "servidor_certificado.pem", "Renfe.com")
    cliente = ClienteTerminal()

    # 2. Ejecutar pruebas
    print("\n--- Prueba 1: Cliente existente ---")
    for b in cliente.consultar_billetes(servidor, "000003"):
        print(f" - {b['origen']} -> {b['destino']} | Salida: {b['hora_salida']} ({b['duracion']})")

    print("\n--- Prueba 2: Cliente inexistente ---")
    cliente.consultar_billetes(servidor, "000005")

    print("\n--- Prueba 3: Nombre vacío ---")
    cliente.consultar_billetes(servidor, "   ")
