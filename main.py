
import getpass, logging, os
from autenticacion import Autenticador
from autoridad_certificadora import AutoridadCertificadora
from encriptado_de_mensajes import ServidorBilletes, ClienteTerminal

#Activar el soporte de colores en windows
os.system("")

class Color:
    ROJO = "\033[91m"
    VERDE = "\033[92m"
    AMARILLO = "\033[93m"
    MORADO_CLARO = "\033[95m"
    CIAN = "\033[96m"
    NEGRITA = "\033[1m"
    RESET = "\033[0m"

class FormateadorColor(logging.Formatter):
    COLORES = {
        logging.DEBUG: Color.CIAN,
        logging.INFO: Color.VERDE,
        logging.WARNING: Color.AMARILLO,
        logging.ERROR: Color.ROJO,
        logging.CRITICAL: Color.ROJO + Color.NEGRITA,
    }
    def format(self, record):
        color = self.COLORES.get(record.levelno, Color.RESET)
        mensaje = super().format(record)
        return f"{color}{mensaje}{Color.RESET}"

handler = logging.StreamHandler()
handler.setFormatter(FormateadorColor("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)

def inicar_infraestructura():
    """Arrancar la PKI, el servidor, la BD y asegurar usuarios de prueba para los billetes"""
    ca = AutoridadCertificadora()
    servidor = ServidorBilletes()
    ca.emitir_certificado_servidor(servidor.pub_file, "servidor_certificado.pem","Avecrypt.com")
    cliente = ClienteTerminal()
    auth = Autenticador(db_path=servidor.db_file)

    if auth.repositorio.obtener_hash("000001") is None:
        for _ in range(4):
            auth.registrar("User1234")
    return servidor, cliente, auth

def menu_sesion_iniciada(usuario_id: str, auth: Autenticador, servidor: ServidorBilletes, cliente: ClienteTerminal):
    """Menú privado una vez que el usuario se ha autenticado con éxito."""
    while True:
        print(f"{Color.MORADO_CLARO}\n=== ÁREA DE CLIENTE (Usuario: {usuario_id}) ==={Color.RESET}")
        print("1. Consultar mis billetes")
        print("2. Cambiar mi contraseña")
        print("3. Eliminar mi cuenta")
        print("4. Cerrar sesión")
        opcion = input("Selecciona una opción: ").strip()

        if opcion == "1":
            billetes = cliente.consultar_billetes(servidor, usuario_id)
            if billetes:
                print(f"\nBilletes verificados para {usuario_id}:")
                for b in billetes:
                    print(
                        f" - [ID {b['id']}] {b['origen']} -> {b['destino']} | "
                        f"Salida: {b['hora_salida']} ({b['duracion']})"
                    )
        elif opcion == "2":
            actual1 = getpass.getpass("Contraseña actual: ")
            actual2 = getpass.getpass("Repite contraseña actual: ")
            nueva = getpass.getpass("Nueva contraseña (mín. 8 chars, 1 mayúscula, 1 número): ")
            if auth.cambiar_contrasena(usuario_id, actual1, actual2, nueva):
                print("Contraseña actualizada correctamente.")
            else:
                print("No se pudo cambiar la contraseña. Revisa los logs.")
        elif opcion == "3":
            confirm_pwd = getpass.getpass("Introduce tu contraseña para continuar con la baja: ")
            
            #Validar identidad antes de pedir confirmación destructiva
            if not auth.autenticar(usuario_id, confirm_pwd):
                print(f"{Color.ROJO}Contraseña incorrecta. Operación cancelada.{Color.RESET}")
                continue

            # Aviso explícito y confirmación Sí/No
            print(f"{Color.AMARILLO}ATENCIÓN: Si eliminas tu cuenta, también se borrarán permanentemente todos tus billetes asociados.{Color.RESET}")
            confirmacion = input("¿Estás seguro de que deseas continuar? (s/n): ").strip().lower()

            if confirmacion in ("s", "si", "sí"):
                servidor.borrar_billetes_usuario(usuario_id)
                if auth.eliminar_cuenta(usuario_id, confirm_pwd):
                    print(f"{Color.VERDE}Cuenta y billetes eliminados correctamente. Cerrando sesión...{Color.RESET}")
                    break
                else:
                    print(f"{Color.ROJO}No se pudo eliminar la cuenta.{Color.RESET}")
            else:
                print("Operación cancelada. Tu cuenta y tus billetes siguen activos.")

        elif opcion == "4":
            print("Sesión cerrada.")
            break
        else:
            print("Opción no válida.")

def main():
    servidor, cliente, auth = inicar_infraestructura()
    
    while True:
        print(f"{Color.MORADO_CLARO}\n=========================================={Color.RESET}")
        print(f"{Color.MORADO_CLARO}   SISTEMA FERROVIARIO SEGURO (AVE-CRYPT)     {Color.RESET}")
        print(f"{Color.MORADO_CLARO}=========================================={Color.RESET}")
        print("1. Iniciar sesión")
        print("2. Registrar nuevo usuario")
        print("3. Salir")
        opcion = input("Selecciona una opción: ").strip()

        if opcion == "1":
            user_id = input("ID de usuario (6 dígitos, ej. 000003): ").strip()

            #Validar formato del ID antes de pedir la contraseña
            if not auth._id_valido(user_id):
                continue
            #Comprobar si el usuario existe antes de pedir contraseña
            if auth.repositorio.obtener_hash(user_id) is None:
                logging.error(f"[AUTH] El usuario '{user_id}' no existe.")
                continue

            password = getpass.getpass("Contraseña (ej. User1234): ")
            if auth.autenticar(user_id, password):
                menu_sesion_iniciada(user_id, auth, servidor, cliente)
            else:
                print(f"{Color.ROJO}Acceso denegado.{Color.RESET}")
        elif opcion == "2":
            print("Requisitos: mínimo 8 caracteres, al menos 1 mayúscula y 1 número.")
            password = getpass.getpass("Elige una contraseña: ")
            nuevo_id = auth.registrar(password)
            if nuevo_id:
                print(f"Registro completado. Tu ID asignado es: {nuevo_id}")
            else:
                print(f"{Color.ROJO}No se pudo completar el registro.{Color.RESET}")
        elif opcion == "3":
            print("Saliendo de la aplicación...")
            break
        else:
            print("Opción no válida.")

if __name__ == "__main__":
    main()