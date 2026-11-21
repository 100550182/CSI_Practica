
import os, json, sqlite3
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
    conn = sqlite3.connect(DB)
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
        conn.commit()
    
    conn.close()


"""Pasos: Recuperar billetes (comprobarlo, eso luego)
la terminal genera una clave simetrica, la cifra con la clave pública de "unos servidores centrales", 
los servidores la descifra con su clave privada y la usa para cifrar 
la información de los billetes de vuelta"""

"""Lado de la interfaz"""
#Recuperar un billete
def connection(name: str):
    #Crear clave simética
    simetryc_key = AESGCM.generate_key(bit_length=128)
    #Encriptar Clave simétrica
    clave_cifrada = public_key.encrypt(simetryc_key, rsa_padding)
    nonce, informacion = servidor_billetes(clave_cifrada, name)
    #Desencriptar la información recibida
    descifrador = AESGCM(simetryc_key)
    mensaje = descifrador.decrypt(nonce, informacion, None)

    return json.loads(mensaje.decode("utf-8"))

"""Lado de los servidores centrales"""
def servidor_billetes(clave_cifrada: bytes, nombre_cliente: str):
    #Consultar los billetes en la base de datos
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row #Para acceder a las columnas por el nombre
    cursor = conn.cursor()
    #Obtener todos los billetes de un usuario concreto
    cursor.execute("""
        SELECT nombre, hora_salida, origen, destino, duracion 
        FROM billetes 
        WHERE nombre = ?
    """, (nombre_cliente,))
    #Convertir las filas de sqlite en una lista de diccionarios
    lista_billetes = [dict(fila) for fila in cursor.fetchall()]
    conn.close()
    #Serializar la lista en un json de bytes para cifrar
    message = json.dumps(lista_billetes).encode("utf-8")
    #Desencriptar la clave simétrica
    simetryc_key = private_key.decrypt(clave_cifrada, rsa_padding)
    #Conexion simetrica establecida
    cifrador = AESGCM(simetryc_key)
    nonce = os.urandom(12)
    encriptado = cifrador.encrypt(nonce, message, None)
    return nonce, encriptado#La forma de enviar el nonce me parece insegura

if __name__ == "__main__":
    iniciar_db()
    
    billetes_ana = connection("Ana")
    print(f"Billetes recuperados para Ana ({len(billetes_ana)}):")
    for b in billetes_ana:
        print(f" - {b['origen']} -> {b['destino']} | Salida: {b['hora_salida']} ({b['duracion']})")
