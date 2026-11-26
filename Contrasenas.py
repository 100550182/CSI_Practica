import sqlite3, re, bcrypt, logging

#Configuración de los logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)

DB = "DataBase.db"

# Conexión con la base de datos
def get_connection():
    try:
        conn = sqlite3.connect(DB)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id            CHAR(6) PRIMARY KEY,
                password_hash CHAR(60) NOT NULL
            )
        """)
        return conn
    except sqlite3.Error as e:
        logging.error(f"[AUTH-DB] Error al contactar con la base de datos: {e}")
        return None
    
#Sección de hash
#==========================================================================
def hash_password(password: str):
    if not isinstance(password, str) or not password:
        logging.warning("[AUTH] La contraseña debe expresarse como un string no vacío.")
        return None
    
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    logging.info("[AUTH] Contraseña procesada con bcrypt (salt aleatorio generado).")
    return hashed.decode("utf-8")

def check_hash(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
#===========================================================================  

def get_next_user(conn):
    #Obtenemos todos los id en uso, ordenados numéricamente.
    rows = conn.execute("SELECT CAST(id AS INTEGER) FROM usuarios ORDER BY CAST(id AS INTEGER) ASC").fetchall()
    expected_id = 1
    for (current_id,) in rows:
        if current_id == expected_id:
            expected_id += 1
        elif current_id > expected_id:
            break #Se encuentra un hueco
    if expected_id > 999999:
        logging.critical("[AUTH] No quedan IDs de usuario disponibles (límite 999999 alcanzado).")
        return None
    return f"{expected_id:06d}"


def check_password(user: str, password: str) -> bool:
    # Control de errores
    if not isinstance(user, str) or not re.fullmatch(r"\d{6}", user):
        logging.warning("[AUTH] El ID del usuario debe ser un string de 6 dígitos.")
        return False
    if not isinstance(password, str) or not password:
        logging.warning("[AUTH] La contraseña debe ser un string no vacío.")
        return False
    
    # Cuerpo de la función
    conn = get_connection()
    if conn is None:
        return False

    try:
        with conn:
            row = conn.execute(
                "SELECT password_hash FROM usuarios WHERE id = ?", (user,)
            ).fetchone()
    except sqlite3.Error as e:
        logging.error(f"[AUTH-DB] Error al consultar credenciales: {e}")
        return False

    if row and check_hash(password, row[0]):
        logging.info(f"[AUTH] Autenticación correcta para el usuario '{user}'.")
        return True

    logging.warning(f"[AUTH] Credenciales incorrectas para el usuario '{user}'.")
    return False


def create_user(password: str):
    if not isinstance(password, str):
        logging.warning("[AUTH] La contraseña debe expresarse como un string.")
        return None
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", password):
        logging.warning("[AUTH] La contraseña debe tener al menos 8 caracteres, una mayúscula y un número.")
        return None

    #Hashear la contraseña
    password_hash = hash_password(password)
    if password_hash is None:
        return None

    conn = get_connection()
    if conn is None:
        return None

    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            new_id = get_next_user(conn)
            if new_id is None:
                return None
            conn.execute(
                "INSERT INTO usuarios (id, password_hash) VALUES (?, ?)",
                (new_id, password_hash),
            )
        logging.info(f"[AUTH] Usuario '{new_id}' registrado correctamente.")
        return new_id
    except sqlite3.Error as e:
        logging.error(f"[AUTH-DB] Error al registrar el usuario en base de datos: {e}")
        return None

    
def change_password(user, old_password1, old_password2, new_password) -> bool:
    # Control de errores
    if not isinstance(user, str) or not re.fullmatch(r"\d{6}", user):
        logging.warning("[AUTH] El ID de usuario debe ser un string de 6 dígitos.")
        return False
    if not all(isinstance(p, str) for p in (old_password1, old_password2, new_password)):
        logging.warning("[AUTH] Todas las contraseñas deben expresarse como strings.")
        return False
    if old_password1 != old_password2:
        logging.warning(f"[AUTH] Las contraseñas actuales no coinciden para el usuario '{user}'.")
        return False
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", new_password):
        logging.warning("[AUTH] La nueva contraseña debe tener al menos 8 caracteres, una mayúscula y un número.")
        return False
    
    if not check_password(user, old_password1):
        return False

    #Hashear la nueva contraseña
    password_hash = hash_password(new_password)
    if password_hash is None:
        return False

    conn = get_connection()
    if conn is None:
        return False
    
    try:
        with conn:
            conn.execute(
                "UPDATE usuarios SET password_hash = ? WHERE id = ?",
                (password_hash, user),
            )
        logging.info(f"[AUTH] Contraseña actualizada correctamente para el usuario '{user}'.")
        return True
    except sqlite3.Error as e:
        logging.error(f"[AUTH-DB] Error al actualizar la contraseña: {e}")
        return False

#funcion de prueba para borrar usuarios de la base de datos
def delete_user(user: str, password: str) -> bool:
    # Control de errores
    if not isinstance(user, str) or not re.fullmatch(r"\d{6}", user):
        logging.warning("[AUTH] El ID de usuario debe ser un string de 6 dígitos.")
        return False
    if not isinstance(password, str) or not password:
        logging.warning("[AUTH] La contraseña debe ser un string no vacío.")
        return False

    # Verificamos credenciales antes de permitir el borrado
    if not check_password(user, password):
        return False

    conn = get_connection()
    if conn is None:
        return False

    try:
        with conn:
            cursor = conn.execute("DELETE FROM usuarios WHERE id = ?", (user,))
            if cursor.rowcount == 0:
                logging.warning(f"[AUTH] No se encontró el usuario '{user}' para eliminar.")
                return False
        logging.info(f"[AUTH] Usuario '{user}' eliminado correctamente.")
        return True
    except sqlite3.Error as e:
        logging.error(f"[AUTH-DB] Error al eliminar el usuario: {e}")
        return False
    

if __name__ == "__main__":
    uid = create_user("Hola1234")
    print(f"Creado: {uid}")
    
    change_password(uid, "Hola1234", "Hola1234", "Hola12345")
    print("Login con nueva contraseña:", check_password(uid, "Hola12345"))
    
    delete_user(uid, "Hola12345")
    print("Login tras borrar:", check_password(uid, "Hola12345"))