"""Pruebas de solo lectura para Security Raid. Ejecutar desde Ubuntu por SSH.
No imprime ni guarda tokens, secretos ni códigos de autorización.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs

import jwt
import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
ISSUER = os.getenv('OIDC_ISSUER', '').rstrip('/')
CLIENT = os.getenv('OIDC_CLIENT_ID', '')
SECRET = os.getenv('OIDC_CLIENT_SECRET', '')
CA = os.getenv('REQUESTS_CA_BUNDLE') or str(ROOT / 'certs/ca-bundle.pem')
REDIRECT = 'http://127.0.0.1:5000/auth/callback'
APP_CERT = '/etc/nginx/ssl/security-raid.crt'
API = 'https://app.lab.local/api'
IP = '100.78.35.106'
JWT_PATTERN = re.compile(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z')


def login():
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    result = {}

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            if url.path != '/auth/callback':
                self.send_error(404)
                return
            if not hmac.compare_digest(query.get('state', [''])[0], state):
                self.send_error(400, 'Estado no valido')
                return
            if 'code' not in query:
                result['error'] = True
                self.send_error(400, 'Autenticacion no completada')
                return
            result['code'] = query['code'][0]
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
            self.wfile.write(b'Codigo recibido. Cierra esta pestana y vuelve a Ubuntu.')

    params = dict(client_id=CLIENT, redirect_uri=REDIRECT, response_type='code',
                  scope='openid profile email', state=state, code_challenge=challenge,
                  code_challenge_method='S256', prompt='login')
    with HTTPServer(('127.0.0.1', 5000), Callback) as server:
        server.timeout = 1
        print('\nAbre esta URL en la ventana especial de Chrome (no compartir):\n')
        print(f'{ISSUER}/protocol/openid-connect/auth?{urlencode(params)}', flush=True)
        deadline = time.monotonic() + 300
        while not result and time.monotonic() < deadline:
            server.handle_request()
    if 'code' not in result:
        raise RuntimeError('No se recibio el callback valido. Comprueba tunel y redirect URI.')
    r = requests.post(f'{ISSUER}/protocol/openid-connect/token', auth=(CLIENT, SECRET),
                      data=dict(grant_type='authorization_code', code=result['code'],
                                redirect_uri=REDIRECT, code_verifier=verifier),
                      verify=CA, timeout=15)
    print(f'Intercambio de codigo: HTTP {r.status_code}')
    if r.status_code != 200:
        raise RuntimeError('Keycloak rechazo el intercambio; revisa la configuracion.')
    return r.json()['access_token']


def check(label, path, expected, token=None):
    # El Bearer viaja a curl por stdin, nunca como argumento de proceso.
    config = ''
    if token is not None:
        if not JWT_PATTERN.fullmatch(token):
            raise RuntimeError('Formato JWT inesperado.')
        config = f'header = "Authorization: Bearer {token}"\n'
    p = subprocess.run(['curl', '--disable', '--noproxy', '*', '--silent', '--show-error',
                        '--max-time', '15', '--cacert', APP_CERT, '--resolve',
                        f'app.lab.local:443:{IP}', '--output', '/dev/null',
                        '--write-out', '%{http_code}', '--config', '-', API + path],
                       input=config, text=True, capture_output=True)
    if p.returncode:
        raise RuntimeError(f'curl fallo (codigo {p.returncode}); revisa TLS y conectividad.')
    status = int(p.stdout)
    print(f'{label}: HTTP {status} | esperado {expected} | {"OK" if status == expected else "FALLO"}', flush=True)
    return status == expected


def main():
    if not ISSUER.startswith('https://') or not CLIENT or not SECRET:
        raise RuntimeError('Faltan variables OIDC en .env.')
    if not Path(CA).is_file() or not Path(APP_CERT).is_file():
        raise RuntimeError('No se encuentran los certificados de confianza.')
    results = [check('46. Sin token', '/incidentes', 401)]
    token = login()
    results.append(check('Control positivo: token valido', '/incidentes', 200, token))
    if not results[-1]:
        raise RuntimeError('El control positivo fallo; no continuar con pruebas negativas.')
    # Solo mostramos claims informativos DESPUES de que la API acepto el token.
    claims = jwt.decode(token, options={'verify_signature': False})
    user = claims.get('preferred_username')
    roles = claims.get('realm_access', {}).get('roles', [])
    print('Usuario:', user)
    if user != 'andres.operador' or 'rol_operador' not in roles:
        raise RuntimeError('Inicia sesion con andres.operador para estas pruebas.')
    header, payload, signature = token.split('.')
    bad_signature = ('A' if signature[0] != 'A' else 'B') + signature[1:]
    results.append(check('47. Firma alterada', '/incidentes', 401, f'{header}.{payload}.{bad_signature}'))
    results.append(check('50a. Operador consulta auditoria', '/auditoria', 403, token))
    results.append(check('50b. Operador consulta configuracion', '/config', 403, token))
    if input('\nEsperar la expiracion real del token para el paso 48? [s/N]: ').strip().lower() == 's':
        delay = max(0, int(claims['exp'] - time.time()) + 3)
        print(f'Esperando {delay} segundos en esta terminal. No se renovara el token.', flush=True)
        time.sleep(delay)
        results.append(check('48. Token expirado', '/incidentes', 401, token))
    else:
        print('48. Pendiente (no se espero la expiracion).')
    print(f'\nResultados correctos: {sum(results)}/{len(results)}')
    return 0 if all(results) else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, requests.RequestException, ValueError, KeyError) as exc:
        # No mostrar excepciones HTTP completas que pudieran contener datos OIDC.
        print('Prueba interrumpida:', str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        raise SystemExit(1)
