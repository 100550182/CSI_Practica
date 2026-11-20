
import sqlite3, re, bcrypt

DB = "passwords.db"

# Conexión con la base de datos
def get_connection():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id            CHAR(6) PRIMARY KEY,
            password_hash CHAR(60) NOT NULL
        )
    """)
    return conn

def check_password(user: str, password: str):
    # Control de errores
    if type(user) != str:
        raise ValueError("Exprese el usuario como un string")
    if not re.fullmatch(r"[0-9]{6}", user):
        raise ValueError("El usuario debe ser un número de 5 cifras")
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    
    # Cuerpo de la función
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
    if not re.fullmatch(r"[0-9]{6}", user):
        raise ValueError("El usuario debe ser un número de 6 cifras")
    
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", password):
        raise ValueError("La contraseña debe tener al menos 8 caracteres y contener al menos un número y una mayúscula.")

    # Cuerpo de la función
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO usuarios (id, password_hash) VALUES (?, ?)",
                (user, hashed.decode("utf-8")),
            )
    except sqlite3.IntegrityError:
        raise ValueError("El usuario ya existe.")

    
def change_password(user, old_password1, old_password2, new_password):
    # Control de errores
    if type(new_password) != str:
        raise ValueError("Exprese la contraseña como un string")
    if not re.fullmatch(r"(?=.*[A-Z])(?=.*\d).{8,}", new_password):
        raise ValueError("La contraseña debe tener al menos 8 caracteres y contener al menos un número y una mayúscula.")
    if old_password1 != old_password2:
        raise ValueError("Las contraseñas antiguas no coinciden.")

    if not check_password(user, old_password1):
        raise ValueError("Usuario o contraseña incorrectos.")

    # Cuerpo de la funcion
    hashed = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())
    with get_connection() as conn:
        conn.execute(
            "UPDATE usuarios SET password_hash = ? WHERE id = ?",
            (hashed.decode("utf-8"), user),
        )

    

if __name__ == "__main__":
    #create_user("000003", "Hola1234")
    change_password("000003", "Hola1234", "Hola1234", "Hola12345")
    print(check_password("000003","Hola1234"))