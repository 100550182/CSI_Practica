
import sqlite3, re, bcrypt

DB = "passwords.db"

def get_connection():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id            CHAR(5) PRIMARY KEY,
            password_hash CHAR(60) NOT NULL
        )
    """)
    return conn

def check_password(user: str, password: str):
    # Control de errores
    if type(user) != str:
        raise ValueError("Exprese el usuario como un string")
    if not re.fullmatch(r"[0-9]{5}", user):
        raise ValueError("El usuario debe ser un número de 5 cifras")
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    
    # Cuerpo de la funcion
    with get_connection() as conn:
        row = conn.execute(
            "SELECT password_hash FROM usuarios WHERE id = ?", (user,)
        ).fetchone()
    if row:
        return bcrypt.checkpw(password.encode("utf-8"), row[0].encode("utf-8"))
    return False

def create_user(user: str, password: str):
    # Control de errores
    if type(user) != str:
        raise ValueError("Exprese el usuario como un string")
    if not re.fullmatch(r"[0-9]{5}", user):
        raise ValueError("El usuario debe ser un número de 5 cifras")
    
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", password):
        raise ValueError("La contraseña debe tener al menos 8 caracteres y contener al menos un número y una mayúscula.")
    
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO usuarios (id, password_hash) VALUES (?, ?)",
                (user, hashed.decode("utf-8")),
            )
    except sqlite3.IntegrityError:
        raise ValueError("El usuario ya existe.")
    
if __name__ == "__main__":
    create_user("00003", "Hola1234")
    print(check_password("00003","Hola1234"))