import os
import ssl
import jwt

from dotenv import load_dotenv
from directorio import Directorio
from pruebas_tokens import check

load_dotenv()

# Obtener un token real de la cuenta de servicio
directorio = Directorio()
token = directorio.headers["Authorization"].split(" ", 1)[1]

issuer = os.environ["OIDC_ISSUER"]
audiencia = os.environ["API_AUDIENCE"]

# Verificar la firma, el emisor y la vigencia
jwks = jwt.PyJWKClient(
    f"{issuer}/protocol/openid-connect/certs",
    ssl_context=ssl.create_default_context(
        cafile=os.environ["REQUESTS_CA_BUNDLE"]
    )
)

clave = jwks.get_signing_key_from_jwt(token).key

claims = jwt.decode(
    token,
    clave,
    algorithms=["RS256"],
    issuer=issuer,
    options={"verify_aud": False}
)

print("Firma del token: Valida")
print("Cliente emisor:", claims.get("azp"))
print("Audiencia recibida:", claims.get("aud"))
print("Audiencia esperada:", audiencia)

aud = claims.get("aud", [])
if isinstance(aud, str):
    aud = [aud]

if audiencia in aud:
    raise SystemExit("El token contiene la audiencia esperada.")

# Consultar la API con el token de otro servicio
check(
    "49. Token de otro servicio",
    "/incidentes",
    401,
    token
)
