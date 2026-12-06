import requests
from getpass import getpass
from urllib.parse import quote

BASE_URL = "https://auth.lab.local:8443"
REALM = "Ciber-Seguridad"
CLIENT_ID = "cli-sgi-directorio-dev"

CERTIFICADO = "/home/ciber/security-raid/certs/ca-bundle.pem"

CLIENT_SECRET = getpass("Client Secret del directorio: ")

# Obtener token de la cuenta de servicio
respuesta = requests.post(
    f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/token",
    data={
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET
    },
    verify=CERTIFICADO,
    timeout=15
)

print("Solicitud de token:", respuesta.status_code)
respuesta.raise_for_status()

token = respuesta.json()["access_token"]

headers = {
    "Authorization": f"Bearer {token}"
}

ADMIN_URL = f"{BASE_URL}/admin/realms/{REALM}"


def consultar(ruta, params=None):
    respuesta = requests.get(
        f"{ADMIN_URL}{ruta}",
        headers=headers,
        params=params,
        verify=CERTIFICADO,
        timeout=15
    )

    respuesta.raise_for_status()
    return respuesta.json()


# Obtener todos los usuarios mediante paginacion
usuarios = []
inicio = 0

while True:
    pagina = consultar(
        "/users",
        params={"first": inicio, "max": 100}
    )

    if not pagina:
        break

    usuarios.extend(pagina)
    inicio += len(pagina)

print("\nTotal de usuarios encontrados:", len(usuarios))

operadores = []

# Comprobar los roles efectivos de cada usuario
for usuario in usuarios:

    if not usuario.get("enabled"):
        continue

    user_id = quote(usuario["id"], safe="")
    username = usuario["username"]

    roles = consultar(
        f"/users/{user_id}/role-mappings/realm/composite"
    )

    nombres_roles = [rol["name"] for rol in roles]

    if username == "andres.operador":
        print("\nRoles efectivos de andres.operador:")
        print(", ".join(nombres_roles))

    if "rol_operador" in nombres_roles:
        operadores.append(usuario)

# Mostrar operadores habilitados
print("\nOperadores encontrados:")

for operador in operadores:
    print("-----------------------------")
    print("Usuario:", operador["username"])
    print("ID:", operador["id"])
    print("Habilitado:", operador["enabled"])

print("\nTotal de operadores:", len(operadores))
