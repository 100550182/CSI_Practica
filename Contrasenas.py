
import json, re, bcrypt

def check_password(user:str,password:str):
    #Control de errores
    if type(user) != str:
        raise ValueError("Exprese el usuario como un string")
    if not re.fullmatch(r"[0-9]{5}", user):
        raise ValueError("El usuario debe ser un número de 5 cifras")
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    #Cuerpo de la funcion
    with open("passwords.json", "r", encoding="utf-8") as f:
        file = json.load(f)
    if user in file:
        return bcrypt.checkpw(password.encode("utf-8"),file[user].encode("utf-8"))
    return False

def create_user(user, password):
    #Control de errores
    if type(user) != str:
        raise ValueError("Exprese el usuario como un string")
    if not re.fullmatch(r"[0-9]{5}", user):
        raise ValueError("El usuario debe ser un número de 5 cifras")
    if type(password) != str:
        raise ValueError("Exprese la contraseña como un string")
    with open("passwords.json", "r", encoding="utf-8") as f:
        file = json.load(f)
    if user in file:
        raise ValueError("El usuario ya existe.")
    #Cuerpo de la funcion
    password_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    file[user] = hashed.decode("utf-8")
    with open("passwords.json", "w", encoding="utf-8") as f:
        json.dump(file, f, indent=4)

if __name__ == "__main__":
    #create_user("00003", "Hola")
    print(check_password("00003","Hola"))