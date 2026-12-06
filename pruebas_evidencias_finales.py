"""Security Raid: pruebas de laboratorio, sin imprimir tokens.
Reutiliza pruebas_tokens.py y pruebas_rbac_reales.py instalados en el servidor.
Solo efectuar DELETE sobre incidentes desechables creados para la prueba.
"""
import argparse
import time
from unittest.mock import patch
import jwt
import requests
import pruebas_tokens as pt
import pruebas_rbac_reales as rb


def identidad(token, usuario, rol):
    claims = jwt.decode(token, options={'verify_signature': False})
    roles = set(claims.get('realm_access', {}).get('roles', []))
    roles_app = {r.lower() for r in roles} & {'rol_admin', 'rol_operador', 'rol_auditor', 'rol_usuario', 'rol_invitado'}
    if claims.get('preferred_username') != usuario or roles_app != {rol}:
        raise RuntimeError('Cuenta o rol incorrecto. Cierra incognito e inicia con ' + usuario)
    print('Cuenta de prueba:', usuario, '| Rol:', rol)
    return claims


def usuario(a, b):
    token = pt.login()
    identidad(token, 'johan.estandar', 'rol_usuario')
    rb.caso(token, 'CP-06: lectura de incidente propio', a, 'PRUEBA RBAC A', 'johan.estandar')
    rb.verificar(token, 'CP-06: lectura de incidente ajeno', 'GET', f'/incidentes/{b}', 404)
    print('CP-05: se enviara DELETE real solamente al incidente desechable A, ya verificado.')
    if input('Escribe PRUEBA para confirmar: ').strip() != 'PRUEBA':
        raise RuntimeError('DELETE cancelado por el usuario.')
    rb.verificar(token, 'CP-05: eliminacion prohibida', 'DELETE', f'/incidentes/{a}', 403)
    rb.caso(token, 'Control: incidente A sigue existiendo', a, 'PRUEBA RBAC A', 'johan.estandar')


def admin(b):
    token = pt.login()
    identidad(token, 'samuel.admin', 'rol_admin')
    rb.caso(token, 'CP-06: administrador consulta incidente B existente', b, 'PRUEBA RBAC B', 'andres.operador')


def renovacion():
    # Captura solo la respuesta del intercambio OIDC en memoria; no toca el codigo de la app.
    endpoint = pt.ISSUER + '/protocol/openid-connect/token'
    original_post = requests.post
    inicial = {}

    def capturar(url, *args, **kwargs):
        r = original_post(url, *args, **kwargs)
        if url == endpoint and kwargs.get('data', {}).get('grant_type') == 'authorization_code' and r.status_code == 200:
            inicial.update(r.json())
        return r

    with patch.object(pt.requests, 'post', side_effect=capturar):
        access = pt.login()
    claims = identidad(access, 'andres.operador', 'rol_operador')
    viejo = inicial.get('refresh_token')
    if not viejo:
        raise RuntimeError('Keycloak no devolvio refresh token.')
    if not pt.check('Control: access token inicial', '/incidentes', 200, access):
        raise RuntimeError('Fallo control positivo.')

    def refresh(rt):
        return original_post(endpoint, auth=(pt.CLIENT, pt.SECRET),
                             data={'grant_type': 'refresh_token', 'refresh_token': rt},
                             verify=pt.CA, timeout=15)

    # Evita un JWT identico emitido en el mismo segundo.
    time.sleep(2)
    r = refresh(viejo)
    print('56. Renovacion: HTTP', r.status_code)
    if r.status_code != 200:
        raise RuntimeError('Keycloak no renovo el token.')
    nuevo = r.json()
    access2, rt2 = nuevo.get('access_token'), nuevo.get('refresh_token')
    if not access2 or not rt2:
        raise RuntimeError('Respuesta de renovacion incompleta.')
    claims2 = identidad(access2, 'andres.operador', 'rol_operador')
    if access2 == access or claims2.get('sub') != claims.get('sub'):
        raise RuntimeError('Access token no cambio o identidad diferente.')
    print('Nuevo access token diferente: SI')
    print('Refresh token diferente:', 'SI' if rt2 != viejo else 'NO')
    if rt2 == viejo or not pt.check('56. API con access token renovado', '/incidentes', 200, access2):
        raise RuntimeError('Fallo en renovacion/rotacion.')
    # Ultima operacion: la reutilizacion puede invalidar la sesion de prueba.
    r2 = refresh(viejo)
    try:
        error = r2.json().get('error')
    except ValueError:
        error = None
    print('57. Reutilizacion del refresh token anterior: HTTP', r2.status_code)
    print('Error OAuth:', 'invalid_grant' if error == 'invalid_grant' else 'otro/no disponible')
    if r2.status_code != 400 or error != 'invalid_grant':
        raise RuntimeError('No se confirmo el rechazo esperado de reutilizacion.')
    print('Renovacion y rotacion: OK')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('modo', choices=['usuario', 'admin', 'renovacion'])
    p.add_argument('a', type=int, nargs='?')
    p.add_argument('b', type=int, nargs='?')
    args = p.parse_args()
    if args.modo == 'usuario':
        if not args.a or not args.b or min(args.a,args.b) <= 0 or args.a == args.b:
            p.error('usuario requiere IDs positivos y distintos A B')
        usuario(args.a, args.b)
    elif args.modo == 'admin':
        if not args.a or args.a <= 0 or args.b is not None:
            p.error('admin requiere solo ID positivo del incidente B')
        admin(args.a)
    else:
        if args.a is not None or args.b is not None:
            p.error('renovacion no requiere IDs')
        renovacion()

if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, TypeError, requests.RequestException, jwt.PyJWTError) as exc:
        print('Prueba interrumpida:', str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        raise SystemExit(1)
