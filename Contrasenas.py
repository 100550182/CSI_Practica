
import sqlite3, re, bcrypt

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
    except sqlite3.Error:
        raise RuntimeError("Error al contactar con la base de datos.")
    
#Sección de hash
#==========================================================================
def hash_password(password: str):
    if (type(password) != str) or not password:
        raise ValueError("Exprese la contraseña como un string no vacío.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")
def check_hash(plain_password: str, hashed_password: str):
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
        raise OverflowError("No quedan id de usuarios disponibles.")
    return f"{expected_id:06d}"


def check_password(user: str, password: str):
    # Control de errores
    if (type(user) != str) or not re.fullmatch(r"\d{6}", user):
        raise ValueError("El ID del usuario debe ser un string de 6 dígitos.")
    if (type(password) != str) or not password:
        raise ValueError("La contraseña debe ser un string no vacio.")
    
    # Cuerpo de la función
    with get_connection() as conn:
        row = conn.execute(
            "SELECT password_hash FROM usuarios WHERE id = ?", (user,)
        ).fetchone()
    if row:
        return check_hash(password, row[0])
    return False


def create_user(password: str):
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", password):
        raise ValueError("La contraseña debe tener al menos 8 caracteres y contener al menos un número y una mayúscula.")

    #Hashear la contraseña
    password_hash = hash_password(password)

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        new_id = get_next_user(conn)
        conn.execute(
            "INSERT INTO usuarios (id, password_hash) VALUES (?, ?)",
            (new_id, password_hash),
        )
    return new_id

    
def change_password(user, old_password1, old_password2, new_password):
    # Control de errores
    if (type(user) != str) or not re.fullmatch(r"\d{6}", user):
        raise ValueError("El ID de usuario debe ser un string de 6 dígitos.")
    if (type(new_password) != str) or (type(old_password1) != str) or (type(old_password2) != str):
        raise ValueError("Todas las contraseñas deben expresarse como strings.")
    if old_password1 != old_password2:
        raise ValueError("Las contraseñas antiguas no coinciden.")
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", new_password):
        raise ValueError("La contraseña debe tener al menos 8 caracteres y contener al menos un número y una mayúscula.")

    if not check_password(user, old_password1):
        raise ValueError("Usuario o contraseña incorrectos.")

    #Hashear la nueva contraseña
    password_hash = hash_password(new_password)

    with get_connection() as conn:
        conn.execute(
            "UPDATE usuarios SET password_hash = ? WHERE id = ?",
            (password_hash, user),
        )
#funcion de prueba para borrar usuarios de la base de datos
def delete_user(user: str, password: str):
    # Control de errores
    if (type(user) != str) or not re.fullmatch(r"\d{6}", user):
        raise ValueError("El ID de usuario debe ser un string de 6 dígitos.")
    if (type(password) != str) or not password:
        raise ValueError("La contraseña debe ser un string no vacío.")

    # Verificamos credenciales antes de permitir el borrado
    if not check_password(user, password):
        raise ValueError("Usuario o contraseña incorrectos.")

    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM usuarios WHERE id = ?", (user,))
        if cursor.rowcount == 0:
            raise ValueError("No se encontró el usuario para eliminar.")

if __name__ == "__main__":
    uid = create_user("Hola1234")
    print(f"Creado: {uid}")
    
    change_password(uid, "Hola1234", "Hola1234", "Hola12345")
    print("Login con nueva contraseña:", check_password(uid, "Hola12345"))
    
    delete_user(uid, "Hola12345")
    print("Login tras borrar:", check_password(uid, "Hola12345"))