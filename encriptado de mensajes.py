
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
DB = DataBase.db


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
    nonce, informacion = tren(clave_cifrada)
    #Desencriptar la información recibida
    descifrador = AESGCM(simetryc_key)
    mensaje = descifrador.decrypt(nonce, informacion, None)
    return mensaje.decode("utf-8")

"""Lado del tren"""
def billete(clave_cifrada):
    #Desencriptar la clave simétrica
    simetryc_key = private_key.decrypt(clave_cifrada, rsa_padding)
    #Conexion simetrica establecida
    cifrador = AESGCM(simetryc_key)
    nonce = os.urandom(12)
    #mensaje para pruebas
    message = b"Tren numero 1: Sistemas OK"
    encriptado = cifrador.encrypt(nonce, message, None)
    return nonce, encriptado#La forma de enviar el nonce me parece insegura

if __name__ == "__main__":
    resultado = connection("001")
    print(f"Respuesta recibida del tren: {resultado}")
