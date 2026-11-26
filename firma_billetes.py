import os
import json
import logging
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

#Parámetros
ECDSA_CURVE = ec.SECP256R1()    # Curva NIST P-256 (256 bits)
HASH_ALGO = hashes.SHA256()

PRIV_SIGN_FILE = "firma_privada.pem"
PUB_SIGN_FILE = "firma_publica.pem"

PRIV_SIGN_PASSWORD = "ClaveFirmaDevTemporal2026!"

def _obtener_password_clave_firma() -> bytes:
    # Evita dejar contraseñas fijas en el código fuente
    pwd = os.environ.get("TREN_SIGN_KEY_PWD", PRIV_SIGN_PASSWORD)
    return pwd.encode("utf-8")

def iniciar_claves_firma():
    if os.path.exists(PRIV_SIGN_FILE) and os.path.exists(PUB_SIGN_FILE):
        logging.info("[FIRMA] Par de claves ECDSA encontrado en disco.")
        return
    
    #Si falta alguna clave, se crean
    logging.info(f"[FIRMA] Generando par de claves ECDSA ({ECDSA_CURVE.name}, {ECDSA_CURVE.key_size} bits)...")
    private_key = ec.generate_private_key(ECDSA_CURVE)
    public_key = private_key.public_key()

    #Cifrar claves
    pem_priv = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(_obtener_password_clave_firma())
    )
    pem_pub = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    #Guardar claves
    with open(PRIV_SIGN_FILE, "wb") as f:
        f.write(pem_priv)
    with open(PUB_SIGN_FILE, "wb") as f:
        f.write(pem_pub)
    logging.info(f"[FIRMA] Claves guardadas: '{PRIV_SIGN_FILE}' (protegida) y '{PUB_SIGN_FILE}'.")


def cargar_clave_privada_firma():
    with open(PRIV_SIGN_FILE, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=_obtener_password_clave_firma()
        )
def cargar_clave_publica_firma():
    with open(PUB_SIGN_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def _serializar_billete(billete: dict) -> bytes:
    """
    Extrae los campos del billete y los serializa de forma determinista
    (sort_keys=True) para que el hash sea idéntico al firmar y al verificar.
    """
    datos_canonicos = {
        "id_usuario": str(billete["id_usuario"]),
        "hora_salida": str(billete["hora_salida"]),
        "origen": str(billete["origen"]),
        "destino": str(billete["destino"]),
        "duracion": str(billete["duracion"])
    }
    return json.dumps(datos_canonicos, sort_keys=True, separators=(",", ":")).encode("utf-8")


def firmar_billete(billete: dict) -> bytes:
    """Firma los datos de un billete con la clave privada ECDSA-P256 del servidor."""
    private_key = cargar_clave_privada_firma()
    payload = _serializar_billete(billete)
    firma = private_key.sign(payload, ec.ECDSA(HASH_ALGO))
    logging.info(f"[SERVIDOR-FIRMA] Billete firmado con ECDSA-P256 + SHA-256 (longitud firma: {len(firma)} bytes).")
    return firma

def verificar_billete(billete: dict, firma_bytes: bytes) -> bool:
    """
    Verifica la firma digital del billete con la clave pública del servidor.
    Devuelve True si es auténtico, False si la firma es inválida o los datos fueron alterados.
    """
    if not firma_bytes:
        logging.warning("[VERIFICADOR] Billete sin firma digital. Rechazado.")
        return False

    public_key = cargar_clave_publica_firma()
    payload = _serializar_billete(billete)

    try:
        public_key.verify(firma_bytes, payload, ec.ECDSA(HASH_ALGO))
        logging.info("[VERIFICADOR] Firma digital VÁLIDA (ECDSA-P256 + SHA-256). Billete auténtico.")
        return True
    except InvalidSignature:
        logging.critical("[VERIFICADOR] ALERTA DE SEGURIDAD: Firma digital INVÁLIDA o billete manipulado.")
        return False
