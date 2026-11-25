
import os, json, sqlite3, logging
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
#Para la firma
from firma_billetes import iniciar_claves_firma, firmar_billete, verificar_billete

#Configuración de los logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
# Generación de claves (Servidores centrales)
RSA_KEY_SIZE = 2048
AES_KEY_BITS = 128

#Gestion y almacenamiento de claves
#=======================================================================
#Rutas a claves de servidor
PRIV_FILE = "clave_privada.pem"
PUB_FILE = "clave_publica.pem"
#Contraseña para la clave privada
KEY_PASSWORD = b"ClaveMaestraServidor2026!"

def iniciar_claves_servidor():
    if os.path.exists(PRIV_FILE) and os.path.exists(PUB_FILE):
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
        encryption_algorithm=serialization.BestAvailableEncryption(KEY_PASSWORD)
    )
    with open(PRIV_FILE, "wb") as f:
        f.write(pem_priv)
    #Serializar y guardar la clave pública 
    pem_pub = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(PUB_FILE, "wb") as f:
        f.write(pem_pub)

    logging.info(f"[CLAVES] Claves guardadas: '{PRIV_FILE}' (cifrada) y '{PUB_FILE}'.")

def cargar_clave_privada():
    #El servidor puede descifrar su clave privada usando su contraseña
    with open(PRIV_FILE, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=KEY_PASSWORD
        )
    
def cargar_clave_publica():
    #Cualquier cliente puede acceder a la clave publica
    with open(PUB_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())

#=======================================================================

#Esquema de padding para RSA, (OAEP)
rsa_padding = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
#Funciones auxiliares criptográficas
#===========================================================================
#Lado del cliente
def cliente_preparar_sesion(public_key):
    #Generar la clave simétrica de la conexion
    simetryc_key = AESGCM.generate_key(bit_length=AES_KEY_BITS)
    logging.info(f"[Cliente]Clave simétrica efímera generada (AES-{AES_KEY_BITS}).")
    #Encriptar la clave simétrica con la clave publica del servidor
    clave_cifrada = public_key.encrypt(simetryc_key, rsa_padding)
    logging.info(f"[Cliente]Clave simétrica cifrada con RSA-{RSA_KEY_SIZE} (OAEP-SHA256).")
    return simetryc_key, clave_cifrada

def cliente_descifrar(simetric_key: bytes, nonce: bytes, datos_cifrados: bytes):
    #Verificar el MAC y descifrar los datos
    descifrador = AESGCM(simetric_key)
    mensaje = descifrador.decrypt(nonce, datos_cifrados, None)
    logging.info(f"[Cliente]Integridad y autenticidad verificadas (Tag AES-{AES_KEY_BITS}-GCM válido).")
    return mensaje

#Lado del servidor
def abrir_sesion_servidor(private_key, clave_cifrada: bytes):
    #Se descifra la clave simétrica utilizando la clave privada del servidor
    simetryc_key = private_key.decrypt(clave_cifrada, rsa_padding)
    logging.info(f"[SERVIDOR] Clave de sesión descifrada con RSA-{RSA_KEY_SIZE} (OAEP-SHA256).")
    return simetryc_key

def servidor_cifra_respuesta(simetric_key: bytes, mensaje: bytes):
    #Cifrar los datos y autenticarlos mediante la clave simetrica
    cifrador = AESGCM(simetric_key)
    nonce = os.urandom(12)
    encriptado = cifrador.encrypt(nonce, mensaje, None)
    logging.info(f"[SERVIDOR] Respuesta cifrada y etiqueta de autenticación generada (AES-{AES_KEY_BITS}-GCM).")
    return nonce, encriptado 
#============================================================================
#Base de datos
DB = "DataBase.db"
def iniciar_db():
    try:
        with sqlite3.connect(DB) as conn:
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
                iniciar_claves_firma()  #Antes de insertar los datos de prueba, se inician las claves de firma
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
                    firma = firmar_billete(billete_dict)    #La inserción pasa por la función de firma para que la columna "firma" tenga valor

                    cursor.execute("""
                        INSERT INTO billetes (id_usuario, hora_salida, origen, destino, duracion, firma)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (uid, hora, orig, dest, dur, firma))
    except sqlite3.Error:
        logging.error("Error al inicializar la base de datos.")


"""Pasos: Recuperar billetes (comprobarlo, eso luego)
la terminal genera una clave simetrica, la cifra con la clave pública de "unos servidores centrales", 
los servidores la descifra con su clave privada y la usa para cifrar 
la información de los billetes de vuelta"""

"""Lado de la interfaz"""
#Recuperar un billete
def connection(name: str):
    if not name or not name.strip():
        logging.warning("[Cliente]Error: Nombre de cliente no válido.")
        return []
    try:
        #Preparar la criptografía de la sesión
        public_key = cargar_clave_publica()
        symetric_key, clave_cifrada = cliente_preparar_sesion(public_key)   

        #Consultar al servidor
        nonce, informacion = servidor_billetes(clave_cifrada, name.strip())

        #Desencriptar la información recibida
        mensaje = cliente_descifrar(symetric_key, nonce, informacion)
        respuesta = json.loads(mensaje.decode("utf-8"))
        
        #Interpretar la respuesta del servidor
        status = respuesta.get("status")
        if status == "ok":      # Verifica la firma de cada billete antes de aceptarlo
            billetes_validos = []
            for b in respuesta.get("billetes", []):
                firma_hex = b.get("firma")
                firma_bytes = bytes.fromhex(firma_hex) if firma_hex else b""
                if verificar_billete(b, firma_bytes):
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
    
    except InvalidTag:
        logging.critical(f"[CLIENTE] FALLO DE AUTENTICACIÓN (AES-{AES_KEY_BITS}-GCM): "
            "La etiqueta MAC no coincide. Mensaje manipulado o clave incorrecta.")
        return []
    except Exception:
        logging.error("[Cliente]Error inesperado en la conexión.")
        return []

"""Lado de los servidores centrales"""
def servidor_billetes(clave_cifrada: bytes, nombre_cliente: str):
    #Desencriptar la clave simétrica
    try:
        private_key = cargar_clave_privada()
        simetryc_key = abrir_sesion_servidor(private_key, clave_cifrada)
    except ValueError:
        raise ValueError("Fallo al descifrar la clave simétrica del cliente.")
    
    #Consultar los billetes en la base de datos
    try:
        with sqlite3.connect(DB) as conn:
            conn.row_factory = sqlite3.Row #Para que las filas se comporten como un diccionario
            cursor = conn.cursor()
            #Obtener todos los billetes de un usuario concreto
            cursor.execute("""
                SELECT id, id_usuario, hora_salida, origen, destino, duracion, firma
                FROM billetes 
                WHERE id_usuario = ?
                """, (nombre_cliente,))
            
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
    except sqlite3.Error:
        payload = {
            "status":"error",
            "mensaje": "Error interno al consultar la base de datos."
        }

    #Serializar la lista en un json de bytes para cifrar
    message = json.dumps(payload).encode("utf-8")
    #Cifrar respuesta antes de devolverla
    return servidor_cifra_respuesta(simetryc_key, message)

if __name__ == "__main__":
    iniciar_claves_servidor()
    iniciar_claves_firma()
    iniciar_db()
    
    print("--- Prueba 1: Cliente existente ---")
    for b in connection("000003"):
        print(f" - {b['origen']} -> {b['destino']} | Salida: {b['hora_salida']} ({b['duracion']})")
        
    print("\n--- Prueba 2: Cliente inexistente ---")
    connection("000005")
    
    print("\n--- Prueba 3: Nombre vacío ---")
    connection("   ")
