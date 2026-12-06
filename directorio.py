"""Consulta de solo lectura del directorio de Security Raid (Keycloak)."""
import os
from urllib.parse import quote, urlsplit

import requests
from dotenv import load_dotenv
from policy import roles_de_claims


class ErrorDirectorio(RuntimeError):
    """El directorio no está disponible o no respondió como se esperaba."""


class Directorio:
    def __init__(self):
        issuer = os.getenv('OIDC_ISSUER', '').rstrip('/')
        partes = urlsplit(issuer)
        if partes.scheme != 'https' or not partes.netloc or '/realms/' not in partes.path:
            raise ErrorDirectorio('OIDC_ISSUER HTTPS inválido.')
        base, realm = issuer.rsplit('/realms/', 1)
        if not realm or '/' in realm or partes.query or partes.fragment:
            raise ErrorDirectorio('OIDC_ISSUER inválido.')
        self.admin_url = f'{base}/admin/realms/{quote(realm, safe="")}'
        self.client_id = os.getenv('DIRECTORY_CLIENT_ID', '')
        secret = os.getenv('DIRECTORY_CLIENT_SECRET', '')
        if not self.client_id or not secret or secret == 'TU_NUEVO_CLIENT_SECRET':
            raise ErrorDirectorio('Faltan las credenciales del directorio.')
        self.verify = os.getenv('REQUESTS_CA_BUNDLE') or os.getenv('SSL_CERT_FILE') or True
        respuesta = self._json('POST', f'{issuer}/protocol/openid-connect/token', data={
            'grant_type': 'client_credentials', 'client_id': self.client_id,
            'client_secret': secret,
        })
        token = respuesta.get('access_token') if isinstance(respuesta, dict) else None
        if not isinstance(token, str) or not token:
            raise ErrorDirectorio('Keycloak no devolvió un access token.')
        self.headers = {'Authorization': f'Bearer {token}'}

    def _json(self, metodo, url, *, permitir_404=False, **kwargs):
        try:
            resp = requests.request(metodo, url, timeout=10, verify=self.verify,
                                    allow_redirects=False, **kwargs)
            if permitir_404 and resp.status_code == 404:
                return None
            if resp.status_code != 200:
                raise ErrorDirectorio(f'Keycloak respondió HTTP {resp.status_code}.')
            return resp.json()
        except (requests.RequestException, ValueError) as exc:
            raise ErrorDirectorio('No se pudo consultar Keycloak.') from None

    def consultar(self, ruta, **kwargs):
        return self._json('GET', self.admin_url + ruta, headers=self.headers, **kwargs)

    def roles_efectivos(self, sub):
        roles = self.consultar(f'/users/{quote(sub, safe="")}/role-mappings/realm/composite')
        if not isinstance(roles, list) or any(not isinstance(r, dict) or not isinstance(r.get('name'), str) for r in roles):
            raise ErrorDirectorio('Respuesta de roles inválida.')
        return roles_de_claims({'realm_access': {'roles': [r['name'] for r in roles]}})

    @staticmethod
    def _identidad(usuario):
        if not isinstance(usuario, dict) or not isinstance(usuario.get('id'), str) or not usuario['id'] or not isinstance(usuario.get('username'), str) or not usuario['username']:
            raise ErrorDirectorio('Respuesta de usuario inválida.')
        return {'sub': usuario['id'], 'username': usuario['username']}

    def obtener_operador(self, sub):
        """Revalida una asignación contra el directorio; None si no es elegible."""
        usuario = self.consultar(f'/users/{quote(sub, safe="")}', permitir_404=True)
        if usuario is None:
            return None
        identidad = self._identidad(usuario)
        if identidad['sub'] != sub:
            raise ErrorDirectorio('El identificador no coincide.')
        if usuario.get('enabled') is not True or self.roles_efectivos(sub) != {'ROL_OPERADOR'}:
            return None
        return identidad

    def listar_operadores(self):
        """Lista habilitados con un único rol de aplicación: operador."""
        operadores = []
        vistos = set()
        inicio = 0
        # Límite defensivo para un laboratorio; si se excede, no devuelve una lista parcial.
        for _ in range(100):
            pagina = self.consultar('/users', params={'first': inicio, 'max': 100})
            if not isinstance(pagina, list):
                raise ErrorDirectorio('Respuesta de usuarios inválida.')
            if not pagina:
                return sorted(operadores, key=lambda u: u['username'].casefold())
            for usuario in pagina:
                identidad = self._identidad(usuario)
                sub = identidad['sub']
                if sub in vistos:
                    continue
                vistos.add(sub)
                if usuario.get('enabled') is True and self.roles_efectivos(sub) == {'ROL_OPERADOR'}:
                    operadores.append(identidad)
            inicio += len(pagina)
        raise ErrorDirectorio('Se superó el límite de paginación del directorio.')


if __name__ == '__main__':
    load_dotenv()
    try:
        directorio = Directorio()
        operadores = directorio.listar_operadores()
        print('Consulta de operadores: OK')
        for operador in operadores:
            validado = directorio.obtener_operador(operador['sub'])
            if validado != operador:
                raise ErrorDirectorio('El operador cambió durante la consulta.')
            print(f"Operador: {operador['username']} | Validación individual: OK")
        print(f'Total de operadores: {len(operadores)}')
    except ErrorDirectorio as exc:
        print(f'Error de directorio: {exc}')
        raise SystemExit(1)
