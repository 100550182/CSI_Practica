
import datetime, logging, os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

#Configuración de los logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)

class AutoridadCertificadora:
    def __init__(self, 
                priv_file: str = "ca_privada.pem", 
                cert_file: str = "ca_certificado.pem",
                env_var: str = "TREN_CA_KEY_PWD", 
                default_password: bytes = "C4_R00t_M4st3r_K3y#2026!_X509_R3nf3",
                rsa_key_size: int = 2048):
        self.priv_file = priv_file
        self.cert_file = cert_file
        self.env_var = env_var
        self.default_password = default_password
        self.rsa_key_size = rsa_key_size
        self._iniciar_ca()

    def _obtener_password(self):
        pwd = os.environ.get(self.env_var, self.default_password)
        return pwd.encode("utf-8")

    def _iniciar_ca(self):
        #Generar el certificado autofirmado de la CA o encontrarlo
        if os.path.exists(self.priv_file) and os.path.exists(self.cert_file):
            logging.info("[PKI-CA] Clave y certificado raíz de la CA encontrados en disco.")
            return

        logging.info("[PKI-CA] Generando clave privada y certificado raíz autofirmado...")

        now = datetime.datetime.now(datetime.timezone.utc)
        #Certificado de la CA
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=self.rsa_key_size)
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
                encryption_algorithm=serialization.BestAvailableEncryption(self._obtener_password())
            ))
        with open(self.cert_file, "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))


    def emitir_certificado_servidor(self, server_pub_file: str, server_cert_file: str, dominio: str = "Avecrypt.com"):
        if os.path.exists(server_cert_file):
            logging.info(f"[PKI-CA] Certificado '{server_cert_file}' ya existe en disco.")
            return
        #Cargar la clave privada y certificado de la CA, y la clave publica
        with open(self.priv_file, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=self._obtener_password())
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
            x509.SubjectAlternativeName([x509.DNSName("Avecrypt.com")]), critical=False
        ).sign(ca_key, hashes.SHA256())

        #Guardar el certificado PEM
        with open(server_cert_file, "wb") as f:
            f.write(server_cert.public_bytes(serialization.Encoding.PEM))
        logging.info("[PKI] Certificados guardados correctamente en disco.")
