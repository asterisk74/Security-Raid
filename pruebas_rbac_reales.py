"""Pruebas RBAC con cuentas reales. Solo usar casos desechables de laboratorio."""
import argparse
import json
import subprocess
import jwt
from pruebas_tokens import login, API, APP_CERT, IP, JWT_PATTERN

USUARIOS = {'operador': ('andres.operador', 'rol_operador'),
            'usuario': ('johan.estandar', 'rol_usuario'),
            'auditor': ('dylan.auditor', 'rol_auditor'),
            'invitado': ('gabriel.invitado', 'rol_invitado')}


def solicitud(token, metodo, ruta, datos=None):
    if not JWT_PATTERN.fullmatch(token):
        raise RuntimeError('Formato JWT inesperado.')
    config = f'header = "Authorization: Bearer {token}"\n'
    args = ['curl', '--disable', '--noproxy', '*', '--silent', '--show-error',
            '--max-time', '15', '--cacert', APP_CERT, '--resolve',
            f'app.lab.local:443:{IP}', '--request', metodo, '--config', '-',
            '--write-out', '\n%{http_code}']
    if datos is not None:
        args += ['--header', 'Content-Type: application/json', '--data', json.dumps(datos)]
    p = subprocess.run(args + [API + ruta], input=config, text=True, capture_output=True)
    if p.returncode:
        raise RuntimeError(f'curl fallo: codigo {p.returncode}. Revisar HTTPS.')
    cuerpo, codigo = p.stdout.rsplit('\n', 1)
    return int(codigo), cuerpo


def verificar(token, etiqueta, metodo, ruta, esperado, datos=None):
    codigo, cuerpo = solicitud(token, metodo, ruta, datos)
    print(f'{etiqueta}: {metodo} {ruta} | HTTP {codigo} | esperado {esperado} | {"OK" if codigo == esperado else "FALLO"}', flush=True)
    if codigo != esperado:
        raise RuntimeError('Resultado inesperado; no se ejecutaran mas pruebas.')
    return json.loads(cuerpo) if codigo == 200 else None


def caso(token, etiqueta, identificador, titulo, creador):
    ruta = f'/incidentes/{identificador}'
    datos = verificar(token, etiqueta, 'GET', ruta, 200)
    if datos.get('titulo') != titulo or datos.get('creador_usuario') != creador:
        raise RuntimeError('El incidente no coincide con el caso de prueba requerido.')
    return datos


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('rol', choices=USUARIOS)
    parser.add_argument('caso_a', type=int, nargs='?')
    parser.add_argument('caso_b', type=int, nargs='?')
    args = parser.parse_args()
    if args.rol != 'invitado' and (args.caso_a is None or args.caso_b is None or args.caso_a <= 0 or args.caso_b <= 0 or args.caso_a == args.caso_b):
        parser.error('Indica dos ID numericos positivos y distintos: A B.')
    usuario, rol = USUARIOS[args.rol]
    token = login()
    claims = jwt.decode(token, options={'verify_signature': False})
    roles = claims.get('realm_access', {}).get('roles', [])
    if claims.get('preferred_username') != usuario or rol not in roles:
        raise RuntimeError(f'Cuenta incorrecta. Inicia sesion como {usuario}.')
    print('Cuenta de prueba:', usuario)
    a = f'/incidentes/{args.caso_a}'
    b = f'/incidentes/{args.caso_b}'
    if args.rol == 'operador':
        detalle = caso(token, '53. Lectura de caso asignado', args.caso_a, 'PRUEBA RBAC A', 'johan.estandar')
        if detalle.get('asignado_usuario') != usuario:
            raise RuntimeError('El caso A no esta asignado al operador.')
        caso(token, 'Control positivo: caso propio', args.caso_b, 'PRUEBA RBAC B', usuario)
        verificar(token, '51. Eliminacion prohibida', 'DELETE', b, 403)
        caso(token, 'Control: caso B sigue existiendo', args.caso_b, 'PRUEBA RBAC B', usuario)
    elif args.rol == 'usuario':
        caso(token, '52a. Lectura de caso propio', args.caso_a, 'PRUEBA RBAC A', usuario)
        verificar(token, '52b. Lectura de caso ajeno', 'GET', b, 404)
    elif args.rol == 'auditor':
        detalle = caso(token, 'Control positivo: lectura auditor', args.caso_a, 'PRUEBA RBAC A', 'johan.estandar')
        verificar(token, '54. Modificacion prohibida', 'PUT', a, 403, {'titulo': detalle['titulo']})
    else:
        datos = verificar(token, '55a. Estadisticas publicas', 'GET', '/estadisticas', 200)
        if datos.get('visibilidad') != 'publica':
            raise RuntimeError('La respuesta no declara visibilidad publica.')
        verificar(token, '55b. Listado interno prohibido', 'GET', '/incidentes', 403)
    print('Todas las pruebas de esta cuenta: OK')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, jwt.PyJWTError) as exc:
        print('Prueba interrumpida:', str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        raise SystemExit(1)
