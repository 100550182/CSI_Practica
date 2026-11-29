import os
import json
import logging
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)


class GestorClavesFirma:
    """Generar, proteger en disco y cargar el par de claves ECDSA"""

    def __init__(
        self,
        priv_file: str = "firma_privada.pem",
        pub_file: str = "firma_publica.pem",
        curva: ec.EllipticCurve = ec.SECP256R1(),   #Utilizada en ECDSA
        env_var: str = "TREN_SIGN_KEY_PWD",
    ):
        self.priv_file = priv_file
        self.pub_file = pub_file
        self.curva = curva
        self.env_var = env_var

    def _obtener_password(self) -> bytes:
        pwd = os.environ.get(self.env_var)
        if not pwd:
            raise EnvironmentError(f"Falta la variable de entorno obligatoria '{self.env_var}' para proteger la clave de firma.")
        return pwd.encode("utf-8")

    def inicializar(self) -> bool:
        """Genera y guarda el par de claves ECDSA si no existe en disco."""
        if os.path.exists(self.priv_file) and os.path.exists(self.pub_file):
            logging.info("[FIRMA-CLAVES] Par de claves ECDSA encontrado en disco.")
            return True

        try:
            logging.info(
                f"[FIRMA-CLAVES] Generando par de claves ECDSA ({self.curva.name}, {self.curva.key_size} bits)..."
            )
            private_key = ec.generate_private_key(self.curva)
            public_key = private_key.public_key()

            pem_priv = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(self._obtener_password()),   #Se encripta y almacena en disco
            )
            pem_pub = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            with open(self.priv_file, "wb") as f:
                f.write(pem_priv)
            with open(self.pub_file, "wb") as f:
                f.write(pem_pub)

            logging.info(
                f"[FIRMA-CLAVES] Claves guardadas: '{self.priv_file}' (protegida) y '{self.pub_file}'."
            )
            return True
        except OSError as e:
            logging.error(f"[FIRMA-CLAVES] Error al guardar las claves en disco: {e}")
            return False

    def cargar_privada(self):
        try:
            with open(self.priv_file, "rb") as f:
                return serialization.load_pem_private_key(
                    f.read(),
                    password=self._obtener_password(),
                )
        except (OSError, ValueError, TypeError) as e:
            logging.error(f"[FIRMA-CLAVES] Error al cargar la clave privada de firma: {e}")
            return None

    def cargar_publica(self):
        try:
            with open(self.pub_file, "rb") as f:
                return serialization.load_pem_public_key(f.read())
        except (OSError, ValueError) as e:
            logging.error(f"[FIRMA-CLAVES] Error al cargar la clave pública de firma: {e}")
            return None


class FirmadorBilletes:
    """Serialización canónica, firma digital y verificación de billetes."""

    CAMPOS_FIRMADOS = ("id_usuario", "hora_salida", "origen", "destino", "duracion")

    def __init__(
        self,
        gestor_claves: GestorClavesFirma | None = None,
        hash_algo: hashes.HashAlgorithm = hashes.SHA256(),
    ):
        self.gestor_claves = gestor_claves or GestorClavesFirma()
        self.hash_algo = hash_algo

    def _serializar(self, billete: dict) -> bytes | None:
        """Serializa los campos esenciales del billete de forma determinista (sort_keys=True)."""
        try:
            datos_canonicos = {
                campo: str(billete[campo]) for campo in self.CAMPOS_FIRMADOS
            }
            return json.dumps(datos_canonicos, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (KeyError, TypeError) as e:
            logging.warning(f"[FIRMA] Datos de billete incompletos o inválidos para serializar: {e}")
            return None

    def firmar(self, billete: dict) -> bytes | None:
        """Firma los datos de un billete con la clave privada ECDSA del servidor."""
        private_key = self.gestor_claves.cargar_privada()
        if private_key is None:
            return None

        payload = self._serializar(billete)
        if payload is None:
            return None

        firma = private_key.sign(payload, ec.ECDSA(self.hash_algo))
        logging.info(
            f"[SERVIDOR-FIRMA] Billete firmado con ECDSA-{self.gestor_claves.curva.name} + "
            f"{self.hash_algo.name} (longitud firma: {len(firma)} bytes)."
        )
        return firma

    def verificar(self, billete: dict, firma_bytes: bytes) -> bool:
        """Verifica la firma digital del billete con la clave pública del servidor."""
        if not isinstance(firma_bytes, (bytes, bytearray)) or not firma_bytes:
            logging.warning("[VERIFICADOR] Billete sin firma digital. Rechazado.")
            return False

        public_key = self.gestor_claves.cargar_publica()
        if public_key is None:
            return False

        payload = self._serializar(billete)
        if payload is None:
            return False

        try:
            public_key.verify(bytes(firma_bytes), payload, ec.ECDSA(self.hash_algo))
            logging.info(
                f"[VERIFICADOR] Firma digital VÁLIDA (ECDSA-{self.gestor_claves.curva.name} + "
                f"{self.hash_algo.name}). Billete auténtico."
            )
            return True
        except InvalidSignature:
            logging.critical("[VERIFICADOR] ALERTA DE SEGURIDAD: Firma digital INVÁLIDA o billete manipulado.")
            return False


if __name__ == "__main__":
    gestor = GestorClavesFirma()
    gestor.inicializar()
    firmador = FirmadorBilletes(gestor)
