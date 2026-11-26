import sqlite3, re, bcrypt, logging

#Configuración de los logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)


class GestorPasswords:
    """Validación de política y operaciones criptográficas con bcrypt"""

    def __init__(self, rounds: int = 12, politica_regex: str = r"(?=.*[A-Z])(?=.*\d).{8,}"):
        self.rounds = rounds
        self.politica_regex = re.compile(politica_regex)

    def es_robusta(self, password: str) -> bool:
        if not isinstance(password, str):
            logging.warning("[AUTH-CRYPTO] La contraseña debe expresarse como un string.")
            return False
        if not self.politica_regex.fullmatch(password):
            logging.warning("[AUTH-CRYPTO] La contraseña debe tener al menos 8 caracteres, una mayúscula y un número.")
            return False
        return True

    def hashear(self, password: str) -> str | None:
        if not isinstance(password, str) or not password:
            logging.warning("[AUTH-CRYPTO] La contraseña debe expresarse como un string no vacío.")
            return None
        salt = bcrypt.gensalt(rounds=self.rounds)
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        logging.info(f"[AUTH-CRYPTO] Hash bcrypt generado (coste={self.rounds}, salt aleatorio).")
        return hashed.decode("utf-8")

    def verificar(self, plain_password: str, hashed_password: str) -> bool:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


class RepositorioUsuarios:
    """Persistencia de usuarios en SQLite"""

    def __init__(self, db_path: str = "DataBase.db"):
        self.db_path = db_path
        self._inicializar_tabla()

    def _conectar(self) -> sqlite3.Connection | None:
        try:
            return sqlite3.connect(self.db_path)
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al contactar con la base de datos: {e}")
            return None

    def _inicializar_tabla(self):
        conn = self._conectar()
        if conn is None:
            return
        try:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS usuarios (
                        id            CHAR(6) PRIMARY KEY,
                        password_hash CHAR(60) NOT NULL
                    )
                """)
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al crear la tabla de usuarios: {e}")

    def _siguiente_id(self, conn: sqlite3.Connection) -> str | None:
        rows = conn.execute(
            "SELECT CAST(id AS INTEGER) FROM usuarios ORDER BY CAST(id AS INTEGER) ASC"
        ).fetchall()
        expected_id = 1
        for (current_id,) in rows:
            if current_id == expected_id:
                expected_id += 1
            elif current_id > expected_id:
                break
        if expected_id > 999999:
            logging.critical("[AUTH-DB] No quedan IDs de usuario disponibles (límite 999999 alcanzado).")
            return None
        return f"{expected_id:06d}"

    def crear_usuario(self, password_hash: str) -> str | None:
        conn = self._conectar()
        if conn is None:
            return None
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                new_id = self._siguiente_id(conn)
                if new_id is None:
                    return None
                conn.execute(
                    "INSERT INTO usuarios (id, password_hash) VALUES (?, ?)",
                    (new_id, password_hash),
                )
            return new_id
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al registrar el usuario: {e}")
            return None

    def obtener_hash(self, user_id: str) -> str | None:
        conn = self._conectar()
        if conn is None:
            return None
        try:
            with conn:
                row = conn.execute(
                    "SELECT password_hash FROM usuarios WHERE id = ?", (user_id,)
                ).fetchone()
            return row[0] if row else None
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al consultar credenciales: {e}")
            return None

    def actualizar_hash(self, user_id: str, nuevo_hash: str) -> bool:
        conn = self._conectar()
        if conn is None:
            return False
        try:
            with conn:
                cursor = conn.execute(
                    "UPDATE usuarios SET password_hash = ? WHERE id = ?",
                    (nuevo_hash, user_id),
                )
            return cursor.rowcount > 0
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al actualizar la contraseña: {e}")
            return False

    def eliminar_usuario(self, user_id: str) -> bool:
        conn = self._conectar()
        if conn is None:
            return False
        try:
            with conn:
                cursor = conn.execute("DELETE FROM usuarios WHERE id = ?", (user_id,))
            return cursor.rowcount > 0
        except sqlite3.Error as e:
            logging.error(f"[AUTH-DB] Error al eliminar el usuario: {e}")
            return False


class Autenticador:
    """Orquesta el registro, login, cambio de clave y baja de pasajeros."""

    FORMATO_ID = re.compile(r"\d{6}")

    def __init__(self, db_path: str = "DataBase.db", rounds: int = 12):
        self.repositorio = RepositorioUsuarios(db_path=db_path)
        self.crypto = GestorPasswords(rounds=rounds)

    def _id_valido(self, user_id: str) -> bool:
        if not isinstance(user_id, str) or not self.FORMATO_ID.fullmatch(user_id):
            logging.warning("[AUTH] El ID de usuario debe ser un string de 6 dígitos.")
            return False
        return True

    def registrar(self, password: str) -> str | None:
        if not self.crypto.es_robusta(password):
            return None

        password_hash = self.crypto.hashear(password)
        if password_hash is None:
            return None

        new_id = self.repositorio.crear_usuario(password_hash)
        if new_id:
            logging.info(f"[AUTH] Usuario '{new_id}' registrado correctamente.")
        return new_id

    def autenticar(self, user_id: str, password: str) -> bool:
        if not self._id_valido(user_id):
            return False
        if not isinstance(password, str) or not password:
            logging.warning("[AUTH] La contraseña debe ser un string no vacío.")
            return False

        stored_hash = self.repositorio.obtener_hash(user_id)
        if stored_hash and self.crypto.verificar(password, stored_hash):
            logging.info(f"[AUTH] Autenticación correcta para el usuario '{user_id}'.")
            return True

        logging.warning(f"[AUTH] Credenciales incorrectas para el usuario '{user_id}'.")
        return False

    def cambiar_contrasena(self, user_id: str, old_pass1: str, old_pass2: str, new_pass: str) -> bool:
        if not self._id_valido(user_id):
            return False
        if not all(isinstance(p, str) for p in (old_pass1, old_pass2, new_pass)):
            logging.warning("[AUTH] Todas las contraseñas deben expresarse como strings.")
            return False
        if old_pass1 != old_pass2:
            logging.warning(f"[AUTH] Las contraseñas actuales no coinciden para el usuario '{user_id}'.")
            return False
        if not self.crypto.es_robusta(new_pass):
            return False
        if not self.autenticar(user_id, old_pass1):
            return False

        nuevo_hash = self.crypto.hashear(new_pass)
        if nuevo_hash is None:
            return False

        if self.repositorio.actualizar_hash(user_id, nuevo_hash):
            logging.info(f"[AUTH] Contraseña actualizada correctamente para el usuario '{user_id}'.")
            return True
        return False

    def eliminar_cuenta(self, user_id: str, password: str) -> bool:
        if not self._id_valido(user_id):
            return False
        if not self.autenticar(user_id, password):
            return False

        if self.repositorio.eliminar_usuario(user_id):
            logging.info(f"[AUTH] Usuario '{user_id}' eliminado correctamente.")
            return True
        logging.warning(f"[AUTH] No se encontró el usuario '{user_id}' para eliminar.")
        return False
    

if __name__ == "__main__":
    auth = Autenticador(db_path="DataBase.db")

    uid = auth.registrar("Hola1234")
    if uid:
        auth.cambiar_contrasena(uid, "Hola1234", "Hola1234", "Hola12345")
        auth.autenticar(uid, "Hola12345")
        auth.eliminar_cuenta(uid, "Hola12345")
        auth.autenticar(uid, "Hola12345")