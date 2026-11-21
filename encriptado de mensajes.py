
import os, json, sqlite3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


#Generación de claves
private_key = rsa.generate_private_key(
public_exponent = 65537,
key_size = 2048
)
public_key = private_key.public_key()

#Esquema de padding para RSA, (OAEP)
rsa_padding = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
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
                    nombre TEXT,
                    hora_salida TEXT,
                    origen TEXT,
                    destino TEXT,
                    duracion TEXT
                )
            """)
            # Insertamos datos de prueba solo si la tabla está vacía
            cursor.execute("SELECT COUNT(*) FROM billetes")
            if cursor.fetchone()[0] == 0:
                datos_prueba = [
                    ("Ana", "08:30", "Madrid", "Barcelona", "2h 30m"),
                    ("Ana", "18:15", "Barcelona", "Valencia", "3h 05m"),
                    ("Carlos", "10:00", "Sevilla", "Madrid", "2h 45m")
                ]
                cursor.executemany("""
                    INSERT INTO billetes (nombre, hora_salida, origen, destino, duracion)
                    VALUES (?, ?, ?, ?, ?)
                """, datos_prueba)
    except sqlite3.Error:
        print("Error al inicializar la base de datos.")


"""Pasos: Recuperar billetes (comprobarlo, eso luego)
la terminal genera una clave simetrica, la cifra con la clave pública de "unos servidores centrales", 
los servidores la descifra con su clave privada y la usa para cifrar 
la información de los billetes de vuelta"""

"""Lado de la interfaz"""
#Recuperar un billete
def connection(name: str):
    if not name or not name.strip():
        print("Error: Debes introducir un nombre de usuario válido.")
        return []
    try:
        #Crear clave simética
        simetryc_key = AESGCM.generate_key(bit_length=128)
        #Encriptar Clave simétrica
        clave_cifrada = public_key.encrypt(simetryc_key, rsa_padding)
        nonce, informacion = servidor_billetes(clave_cifrada, name.strip())
        #Desencriptar la información recibida
        descifrador = AESGCM(simetryc_key)
        mensaje = descifrador.decrypt(nonce, informacion, None)
        respuesta = json.loads(mensaje.decode("utf-8"))
        #Interpretar la respuesta del servidor
        status = respuesta.get("status")
        if status == "ok":
            return respuesta.get("billetes", [])
        elif status == "vacio":
            print(f"Aviso: {respuesta.get('mensaje')}")
            return []
        else:
            print(f"Error del servidor: {respuesta.get('mensaje', 'Error desconocido')}")
            return []
    
    except InvalidTag:
        print("Los datos recibidos están corruptos o fueron alterados.")
        return []
    except Exception:
        print("Error inesperado en la conexión.")
        return []

"""Lado de los servidores centrales"""
def servidor_billetes(clave_cifrada: bytes, nombre_cliente: str):
    #Desencriptar la clave simétrica
    try:
        simetryc_key = private_key.decrypt(clave_cifrada, rsa_padding)
    except ValueError:
        raise("Fallo al descifrar la clave simétrica del cliente.")
    #Consultar los billetes en la base de datos
    try:
        with sqlite3.connect(DB) as conn:
            conn.row_factory = sqlite3.Row #Para que las filas se comporten como un diccionario
            cursor = conn.cursor()
            #Obtener todos los billetes de un usuario concreto
            cursor.execute("""
                SELECT nombre, hora_salida, origen, destino, duracion 
                FROM billetes 
                WHERE nombre = ?
            """, (nombre_cliente,))
            #Convertir las filas de sqlite en una lista de diccionarios
            lista_billetes = [dict(fila) for fila in cursor.fetchall()]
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
        conn.close()
    except sqlite3.Error:
        payload = {
            "status":"error",
            "mensaje": "Error interno al consultar la base de datos."
        }
    #Serializar la lista en un json de bytes para cifrar
    message = json.dumps(payload).encode("utf-8")
    #Conexion simetrica establecida
    cifrador = AESGCM(simetryc_key)
    nonce = os.urandom(12)
    encriptado = cifrador.encrypt(nonce, message, None)
    return nonce, encriptado#La forma de enviar el nonce me parece insegura

if __name__ == "__main__":
    iniciar_db()
    
    print("--- Prueba 1: Cliente existente (sensible a mayúsculas) ---")
    for b in connection("Ana"):
        print(f" - {b['origen']} -> {b['destino']} | Salida: {b['hora_salida']} ({b['duracion']})")
        
    print("\n--- Prueba 2: Cliente inexistente ---")
    connection("Roberto")
    
    print("\n--- Prueba 3: Nombre vacío ---")
    connection("   ")
