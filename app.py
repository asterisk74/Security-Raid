"""SGI académico: Flask + OIDC + API con JWT. Sin autenticación falsa de desarrollo."""
import os
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode, quote

import requests
from authlib.integrations.flask_client import OAuth
from cachelib.file import FileSystemCache
from dotenv import load_dotenv
from flask import (Blueprint, Flask, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from sqlalchemy import inspect, text, or_

from directorio import Directorio, ErrorDirectorio
from policy import campos_editables, puede, roles_de_claims, scopes_de_claims
from middleware.authz import ValidadorAccessToken, autenticar_peticion, autorizado, requerir_autorizacion

load_dotenv()
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv('SECRET_KEY', ''),
    SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL', 'sqlite:///sgi.db'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_TYPE='cachelib',
    SESSION_CACHELIB=FileSystemCache(cache_dir=os.getenv('SESSION_CACHE_DIR', os.path.join(app.root_path, '.sessions')), threshold=1000, mode=0o600),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE', 'false').lower() == 'true',
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=256 * 1024,
)
if len(app.config['SECRET_KEY']) < 32 or app.config['SECRET_KEY'].startswith('REEMPLAZAR'):
    raise RuntimeError('Configura SECRET_KEY segura en .env (mínimo 32 caracteres).')

# Solo confiar en 1 proxy bajo control propio (Nginx) en el despliegue.
if os.getenv('TRUST_NGINX_PROXY', 'false').lower() == 'true':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

db = SQLAlchemy(app)
Session(app)
csrf = CSRFProtect(app)

auth_issuer = os.getenv('OIDC_ISSUER', '').rstrip('/')
client_id = os.getenv('OIDC_CLIENT_ID', 'cli-sgi-dev')
client_secret = os.getenv('OIDC_CLIENT_SECRET', '')
api_audience = os.getenv('API_AUDIENCE', 'cli-sgi-api-dev')
site_url = os.getenv('SITE_URL', 'http://127.0.0.1:5000').rstrip('/')
api_base = os.getenv('API_BASE_URL', 'http://127.0.0.1:5000/api').rstrip('/')
oidc_ready = bool(auth_issuer and client_id and client_secret)
oauth = OAuth(app)
if oidc_ready:
    oauth.register(
        name='keycloak', client_id=client_id, client_secret=client_secret,
        server_metadata_url=f'{auth_issuer}/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid profile email', 'code_challenge_method': 'S256'},
    )
validador = ValidadorAccessToken(auth_issuer if oidc_ready else '', api_audience, client_id,
                                  os.getenv('SSL_CERT_FILE') or None)


class Incidente(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    titulo = db.Column(db.String(160), nullable=False)
    descripcion = db.Column(db.Text, nullable=False)
    prioridad = db.Column(db.String(20), nullable=False, default='media')
    estado = db.Column(db.String(30), nullable=False, default='abierto')
    creador_sub = db.Column(db.String(160), nullable=False, index=True)
    asignado_sub = db.Column(db.String(160), nullable=True)
    asignado_usuario = db.Column(db.String(255), nullable=True)
    creador_usuario = db.Column(db.String(100), nullable=False)
    creado_en = db.Column(db.DateTime(timezone=True), nullable=False,
                           default=lambda: datetime.now(timezone.utc))

    def as_dict(self):
        return {'id': self.id, 'titulo': self.titulo, 'descripcion': self.descripcion,
                'prioridad': self.prioridad, 'estado': self.estado,
                'creador_usuario': self.creador_usuario,
                'creado_en': self.creado_en.isoformat() if self.creado_en else None}


class Comentario(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incidente_id = db.Column(db.Integer, db.ForeignKey('incidente.id'), nullable=False)
    autor_sub = db.Column(db.String(160), nullable=False)
    autor_usuario = db.Column(db.String(255), nullable=True)
    texto = db.Column(db.Text, nullable=False)
    fecha = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Auditoria(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_sub = db.Column(db.String(160), nullable=False)
    actor_usuario = db.Column(db.String(255), nullable=True)
    accion = db.Column(db.String(80), nullable=False)
    recurso = db.Column(db.String(80), nullable=False)
    fecha = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Configuracion(db.Model):
    clave = db.Column(db.String(50), primary_key=True)
    valor = db.Column(db.String(30), nullable=False)


@app.cli.command('init-db')
def init_db():
    """Crea tablas de laboratorio (no es un sistema de migraciones)."""
    db.create_all()
    # Migración aditiva: conserva incidentes de la versión anterior.
    columnas = {'incidente': {'asignado_sub': 'VARCHAR(160)', 'asignado_usuario': 'VARCHAR(255)'},
                'comentario': {'autor_usuario': 'VARCHAR(255)'},
                'auditoria': {'actor_usuario': 'VARCHAR(255)'}}
    with db.engine.begin() as conn:
        for tabla, campos in columnas.items():
            existentes = {c['name'] for c in inspect(conn).get_columns(tabla)}
            for nombre, tipo in campos.items():
                if nombre not in existentes:
                    conn.execute(text(f'ALTER TABLE {tabla} ADD COLUMN {nombre} {tipo}'))
    if not db.session.get(Configuracion, 'alertas_habilitadas'):
        db.session.add(Configuracion(clave='alertas_habilitadas', valor='true'))
        db.session.commit()
    print('Base de datos SGI inicializada.')


@app.cli.command('completar-nombres')
def completar_nombres():
    """Recupera nombres actuales para registros antiguos sin alterar sus identificadores."""
    import click
    registros = [(x, 'asignado_sub', 'asignado_usuario') for x in Incidente.query.filter(Incidente.asignado_sub.is_not(None), Incidente.asignado_usuario.is_(None)).all()]
    registros += [(x, 'autor_sub', 'autor_usuario') for x in Comentario.query.filter_by(autor_usuario=None).all()]
    registros += [(x, 'actor_sub', 'actor_usuario') for x in Auditoria.query.filter_by(actor_usuario=None).all()]
    nombres = {}
    try:
        directorio = Directorio() if registros else None
        for registro, campo_sub, _ in registros:
            sub = getattr(registro, campo_sub)
            if sub in nombres:
                continue
            usuario = directorio.consultar(f'/users/{quote(sub, safe="")}', permitir_404=True)
            if usuario is None:
                nombres[sub] = None
            elif not isinstance(usuario, dict) or usuario.get('id') != sub or not isinstance(usuario.get('username'), str) or not usuario['username']:
                raise ErrorDirectorio('Respuesta de identidad inválida.')
            else:
                nombres[sub] = usuario['username']
        actualizados = 0
        for registro, campo_sub, campo_nombre in registros:
            nombre = nombres.get(getattr(registro, campo_sub))
            if nombre:
                setattr(registro, campo_nombre, nombre)
                actualizados += 1
        db.session.commit()
    except ErrorDirectorio as exc:
        db.session.rollback()
        raise click.ClickException('No se pudieron recuperar nombres; se conservaron los registros originales.') from exc
    print(f'Registros con nombre recuperado: {actualizados}; sin resolver: {len(registros)-actualizados}')


def refresh_session_token():
    """Renueva access token y reemplaza refresh token rotado en sesión del servidor."""
    data = session.get('token') or {}
    if not data:
        return None
    if float(data.get('expires_at', 0)) > time.time() + 30:
        return data.get('access_token')
    if not oidc_ready or not data.get('refresh_token'):
        session.clear()
        return None
    try:
        resp = requests.post(
            f'{auth_issuer}/protocol/openid-connect/token',
            data={'grant_type': 'refresh_token', 'refresh_token': data['refresh_token']},
            auth=(client_id, client_secret), timeout=8,
        )
        resp.raise_for_status()
        new = resp.json()
        if not new.get('access_token') or not new.get('refresh_token'):
            raise ValueError('Respuesta de renovación incompleta')
        data.update(new)
        data['expires_at'] = time.time() + int(new['expires_in'])
        session['token'] = data
        return new['access_token']
    except (requests.RequestException, ValueError, KeyError):
        session.clear()
        return None



def verificar_token_firmado(raw):
    return validador.verificar(raw)


@app.context_processor
def permisos_para_plantillas():
    """Oculta enlaces no autorizados; la API verifica TODO nuevamente."""
    roles = getattr(g, 'roles_web', set())
    scopes = getattr(g, 'scopes_web', set())
    return {'roles_web': roles, 'permitido': lambda accion: puede(roles, accion, scopes=scopes)}



def requiere_sesion(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        token = refresh_session_token()
        perfil = session.get('usuario') or {}
        claims = verificar_token_firmado(token)
        if not claims or claims.get('sub') != perfil.get('sub'):
            session.clear()
            flash('Debes iniciar sesión con Keycloak para continuar.', 'warning')
            return redirect(url_for('inicio'))
        g.roles_web = roles_de_claims(claims)
        g.scopes_web = scopes_de_claims(claims)
        if len(g.roles_web) != 1:
            session.clear()
            return ('Sin rol de aplicación autorizado o roles incompatibles.', 403)
        return view(*args, **kwargs)
    return wrapped


@app.get('/')
def inicio():
    return render_template('inicio.html', oidc_ready=oidc_ready)


@app.get('/login')
def login():
    if not oidc_ready:
        return ('Keycloak todavía no está configurado. La aplicación permanece protegida.', 503)
    response = oauth.keycloak.authorize_redirect(
        f'{site_url}/auth/callback'
    )
    response.set_data(b'')
    return response


@app.get('/auth/callback')
def callback():
    if not oidc_ready:
        return ('Keycloak no configurado', 503)
    try:
        token = oauth.keycloak.authorize_access_token()
        # Authlib valida ID token: firma y claims (iss, aud, exp, nonce) + state.
        user = token.get('userinfo') or {}
        if not user.get('sub') or not token.get('access_token') or not token.get('id_token'):
            raise ValueError('ID token o access token incompleto')
        access_claims = verificar_token_firmado(token['access_token'])
        if not access_claims or access_claims.get('sub') != user['sub']:
            raise ValueError('El access token no es válido para la API o no coincide el sujeto')
    except Exception:
        app.logger.warning('Falló el proceso OIDC; no se muestra token ni secreto.')
        session.clear()
        return ('Error de autenticación OIDC. Revisa configuración y registros.', 401)
    session['login_transition'] = True
    app.session_interface.regenerate(session)
    session.clear()
    # Evitar persistir instancias UserInfo; solo datos JSON serializables.
    token = {k: v for k, v in token.items() if k != 'userinfo'}
    token['expires_at'] = token.get('expires_at', time.time() + int(token.get('expires_in', 300)))
    session['token'] = token
    session['usuario'] = {'sub': user['sub'], 'nombre': user.get('preferred_username', 'usuario')}
    return redirect(url_for('dashboard'))


@app.post('/logout')
def logout():
    token = session.get('token') or {}
    id_hint = token.get('id_token')
    session.clear()
    # RP-initiated logout: cierra Keycloak además de la sesión web.
    if oidc_ready:
        query = {'client_id': client_id, 'post_logout_redirect_uri': site_url + '/'}
        if id_hint:
            query['id_token_hint'] = id_hint
        response = redirect(
            f'{auth_issuer}/protocol/openid-connect/logout?{urlencode(query)}'
        )
        response.set_data(b'')
        return response
    response = redirect(url_for('inicio'))
    response.set_data(b'')
    return response


def api_interna(metodo, path, json_body=None):
    token = refresh_session_token()
    if not token:
        return 401, {'error': 'La sesión ha expirado'}
    try:
        resp = requests.request(metodo, f'{api_base}{path}',
                                headers={'Authorization': f'Bearer {token}'},
                                json=json_body, timeout=25 if path == '/operadores' or path.endswith('/asignacion') else 8)
        return resp.status_code, resp.json() if resp.content else {}
    except (requests.RequestException, ValueError):
        return 503, {'error': 'No se pudo acceder a la API'}


@app.get('/dashboard')
@requiere_sesion
def dashboard():
    estado, datos = api_interna('GET', '/estadisticas')
    estado_casos, casos = api_interna('GET', '/incidentes')
    return render_template(
        'dashboard.html', datos=datos if estado == 200 else {},
        estado=estado,
        recientes=casos[:5] if estado_casos == 200 and isinstance(casos, list) else [],
        estado_casos=estado_casos,
    )


@app.get('/incidentes')
@requiere_sesion
def incidentes_web():
    busqueda = request.args.get('q', '').strip()[:100]
    estado_filtro = request.args.get('estado', '').strip()
    prioridad_filtro = request.args.get('prioridad', '').strip()
    params = {k: v for k, v in [('q', busqueda), ('estado', estado_filtro),
                                 ('prioridad', prioridad_filtro)] if v}
    url = '/incidentes' + ('?' + urlencode(params) if params else '')
    estado, datos = api_interna('GET', url)
    return render_template('incidentes.html',
                           casos=datos if estado == 200 and isinstance(datos, list) else [],
                           estado=estado, filtros=params)


@app.route('/incidentes/nuevo', methods=['GET', 'POST'])
@requiere_sesion
def nuevo_web():
    if not puede(g.roles_web, 'casos:crear', scopes=g.scopes_web):
        return ('No autorizado', 403)
    if request.method == 'POST':
        payload = {k: request.form.get(k, '') for k in ('titulo', 'descripcion', 'prioridad')}
        estado, datos = api_interna('POST', '/incidentes', payload)
        if estado == 201:
            flash('Incidente registrado correctamente.', 'success')
            return redirect(url_for('detalle_web', identificador=datos['id']))
        flash(f'No se pudo crear el incidente ({estado}): {datos.get("error", "Error")}', 'warning')
    return render_template('nuevo.html')


@app.get('/incidentes/<int:identificador>')
@requiere_sesion
def detalle_web(identificador):
    estado, caso = api_interna('GET', f'/incidentes/{identificador}')
    comentarios_estado, comentarios = (api_interna('GET', f'/incidentes/{identificador}/comentarios')
                                      if estado == 200 else (estado, []))
    operadores_estado, operadores = (api_interna('GET', '/operadores')
                                    if estado == 200 and caso.get('acciones', {}).get('asignar') else (None, []))
    return render_template('detalle.html', caso=caso if estado == 200 else None,
                           operadores=operadores if operadores_estado == 200 else [],
                           operadores_estado=operadores_estado, estado=estado,
                           comentarios=comentarios if comentarios_estado == 200 else [],
                           comentarios_estado=comentarios_estado)


@app.route('/incidentes/<int:identificador>/editar', methods=['GET', 'POST'])
@requiere_sesion
def editar_web(identificador):
    estado, caso = api_interna('GET', f'/incidentes/{identificador}')
    if estado != 200:
        return render_template('editar.html', caso=None, estado=estado)
    campos = caso.get('campos_editables', [])
    if not caso.get('acciones', {}).get('editar'):
        return render_template('editar.html', caso=None, estado=403)
    if request.method == 'POST':
        payload = {k: request.form[k] for k in campos if k in request.form}
        if payload:
            status, datos = api_interna('PUT', f'/incidentes/{identificador}', payload)
            if status == 200:
                flash('Cambios guardados correctamente.', 'success')
                return redirect(url_for('detalle_web', identificador=identificador))
            flash(f'No se pudo actualizar ({status}): {datos.get("error", "Error")}', 'warning')
        else:
            flash('No se recibieron campos editables.', 'warning')
    return render_template('editar.html', caso=caso, estado=estado, campos=campos)


@app.post('/incidentes/<int:identificador>/comentarios')
@requiere_sesion
def agregar_comentario_web(identificador):
    texto = request.form.get('texto', '').strip()
    estado, datos = api_interna('POST', f'/incidentes/{identificador}/comentarios', {'texto': texto})
    flash('Comentario registrado.' if estado == 201
          else f'No se pudo comentar ({estado}): {datos.get("error", "Error")}',
          'success' if estado == 201 else 'warning')
    return redirect(url_for('detalle_web', identificador=identificador))


@app.post('/incidentes/<int:identificador>/eliminar')
@requiere_sesion
def eliminar_web(identificador):
    estado, datos = api_interna('DELETE', f'/incidentes/{identificador}')
    if estado == 204:
        flash('Incidente eliminado correctamente.', 'success')
        return redirect(url_for('incidentes_web'))
    flash(f'No se pudo eliminar ({estado}): {datos.get("error", "Error")}', 'warning')
    return redirect(url_for('detalle_web', identificador=identificador))


@app.post('/incidentes/<int:identificador>/asignacion')
@requiere_sesion
def asignar_web(identificador):
    if 'asignado_sub' not in request.form:
        return ('Selecciona una asignación válida.', 400)
    sub = request.form['asignado_sub'].strip() or None
    estado, datos = api_interna('PUT', f'/incidentes/{identificador}/asignacion', {'asignado_sub': sub})
    flash('Asignación guardada.' if estado == 200 else f'No se pudo asignar ({estado}): {datos.get("error", "Error")}',
          'success' if estado == 200 else 'warning')
    return redirect(url_for('detalle_web', identificador=identificador))


@app.get('/estadisticas')
@requiere_sesion
def estadisticas_web():
    estado, datos = api_interna('GET', '/estadisticas')
    return render_template('estadisticas.html', datos=datos if estado == 200 else {}, estado=estado)


@app.get('/auditoria')
@requiere_sesion
def auditoria_web():
    estado, datos = api_interna('GET', '/auditoria')
    return render_template('auditoria.html', eventos=datos if estado == 200 else [], estado=estado)


@app.route('/admin', methods=['GET', 'POST'])
@requiere_sesion
def administracion_web():
    if request.method == 'POST':
        activar = request.form.get('alertas_habilitadas') == 'true'
        estado, datos = api_interna('PUT', '/config', {'alertas_habilitadas': activar})
        flash('Configuración guardada.' if estado == 200
              else f'No se pudo actualizar ({estado}): {datos.get("error", "Error")}',
              'success' if estado == 200 else 'warning')
        return redirect(url_for('administracion_web'))
    estado, datos = api_interna('GET', '/config')
    return render_template('admin.html', datos=datos if estado == 200 else {}, estado=estado)


api = Blueprint('api', __name__, url_prefix='/api')
csrf.exempt(api)  # API no usa cookies; exige exclusivamente Authorization: Bearer.


@api.before_request
def API_autenticacion():
    return autenticar_peticion(verificar_token_firmado)


def negar():
    return jsonify(error='No autorizado para esta operación'), 403


def auditar(accion, recurso):
    db.session.add(Auditoria(actor_sub=g.sub, actor_usuario=nombre_actor(), accion=accion, recurso=recurso))


def nombre_actor():
    nombre = g.claims.get('preferred_username')
    return nombre if isinstance(nombre, str) and nombre else None


@api.get('/perfil')
def api_perfil():
    return jsonify(usuario=g.claims.get('preferred_username', 'usuario'), roles=sorted(g.roles))


def limitar_consulta(q):
    if g.roles == {'ROL_USUARIO'}:
        return q.filter(Incidente.creador_sub == g.sub)
    if g.roles == {'ROL_OPERADOR'}:
        return q.filter(or_(Incidente.creador_sub == g.sub, Incidente.asignado_sub == g.sub))
    return q


@api.get('/incidentes')
@requerir_autorizacion('casos:listar')
def api_listar():
    q = Incidente.query.order_by(Incidente.id.desc())
    q = limitar_consulta(q)
    estado = request.args.get('estado', '')
    prioridad = request.args.get('prioridad', '')
    busqueda = request.args.get('q', '').strip()
    if estado and estado not in {'abierto', 'en_revision', 'resuelto'}:
        return jsonify(error='Estado de búsqueda inválido'), 400
    if prioridad and prioridad not in {'baja', 'media', 'alta', 'critica'}:
        return jsonify(error='Prioridad de búsqueda inválida'), 400
    if len(busqueda) > 100:
        return jsonify(error='Búsqueda demasiado larga'), 400
    if estado:
        q = q.filter(Incidente.estado == estado)
    if prioridad:
        q = q.filter(Incidente.prioridad == prioridad)
    if busqueda:
        q = q.filter(Incidente.titulo.ilike(f'%{busqueda}%'))
    return jsonify([x.as_dict() for x in q.limit(100).all()])


@api.post('/incidentes')
@requerir_autorizacion('casos:crear')
def api_crear():
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict):
        return jsonify(error='Se espera un objeto JSON'), 400
    titulo, descripcion = str(d.get('titulo', '')).strip(), str(d.get('descripcion', '')).strip()
    prioridad = str(d.get('prioridad', 'media')).lower()
    if not (3 <= len(titulo) <= 160 and 5 <= len(descripcion) <= 4000):
        return jsonify(error='Título o descripción inválida'), 400
    if prioridad not in {'baja', 'media', 'alta', 'critica'}:
        return jsonify(error='Prioridad inválida'), 400
    caso = Incidente(titulo=titulo, descripcion=descripcion, prioridad=prioridad,
                     creador_sub=g.sub, creador_usuario=g.claims.get('preferred_username', 'usuario'))
    db.session.add(caso)
    db.session.flush()
    auditar('casos:crear', f'caso:{caso.id}')
    db.session.commit()
    return jsonify(caso.as_dict()), 201


@api.route('/incidentes/<int:cid>', methods=['GET', 'PUT', 'DELETE'])
def api_detalle(cid):
    caso = db.session.get(Incidente, cid)
    if not caso:
        return jsonify(error='No encontrado'), 404
    propio = caso.creador_sub == g.sub
    asignado = caso.asignado_sub == g.sub
    if request.method == 'GET':
        if not autorizado('casos:leer', propio, asignado):
            return jsonify(error='No encontrado'), 404  # Evita revelar casos ajenos.
        respuesta = caso.as_dict()
        respuesta['asignado_usuario'] = caso.asignado_usuario
        respuesta['tiene_asignacion'] = bool(caso.asignado_sub)
        respuesta['acciones'] = {
            'editar': autorizado('casos:editar', propio, asignado),
            'borrar': autorizado('casos:borrar', propio, asignado),
            'comentar': autorizado('comentarios:crear', propio, asignado),
        }
        if autorizado('casos:asignar'):
            respuesta['asignado_sub'] = caso.asignado_sub
        respuesta['acciones']['asignar'] = autorizado('casos:asignar')
        respuesta['campos_editables'] = sorted(campos_editables(g.roles, propio, asignado, scopes=g.scopes))
        return jsonify(respuesta)
    if request.method == 'DELETE':
        if not autorizado('casos:borrar', propio, asignado):
            return negar()
        Comentario.query.filter_by(incidente_id=cid).delete(synchronize_session=False)
        db.session.delete(caso)
        auditar('casos:borrar', f'caso:{cid}')
        db.session.commit()
        return '', 204
    if not autorizado('casos:editar', propio, asignado):
        return negar()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict):
        return jsonify(error='Se espera un objeto JSON'), 400
    permitidos = campos_editables(g.roles, propio, asignado, scopes=g.scopes)
    if not d or not set(d).issubset(permitidos):
        return negar()
    for campo, valor in d.items():
        if not isinstance(valor, str):
            return jsonify(error=f'Valor inválido para {campo}'), 400
        valor = valor.strip()
        if campo == 'titulo' and not 3 <= len(valor) <= 160:
            return jsonify(error='Título inválido'), 400
        if campo == 'descripcion' and not 5 <= len(valor) <= 4000:
            return jsonify(error='Descripción inválida'), 400
        if campo == 'estado' and valor not in {'abierto', 'en_revision', 'resuelto'}:
            return jsonify(error='Estado inválido'), 400
        if campo == 'prioridad' and valor not in {'baja', 'media', 'alta', 'critica'}:
            return jsonify(error='Prioridad inválida'), 400
        setattr(caso, campo, valor)
    auditar('casos:editar', f'caso:{cid}')
    db.session.commit()
    return jsonify(caso.as_dict())


@api.route('/incidentes/<int:cid>/comentarios', methods=['GET', 'POST'])
def api_comentarios(cid):
    caso = db.session.get(Incidente, cid)
    if not caso:
        return jsonify(error='No encontrado'), 404
    propio = caso.creador_sub == g.sub
    asignado = caso.asignado_sub == g.sub
    if not autorizado('casos:leer', propio, asignado):
        return jsonify(error='No encontrado'), 404
    if request.method == 'GET':
        return jsonify([{'id': x.id, 'texto': x.texto, 'autor': x.autor_sub, 'autor_usuario': x.autor_usuario,
                         'fecha': x.fecha.isoformat() if x.fecha else ''}
                        for x in Comentario.query.filter_by(incidente_id=cid)
                        .order_by(Comentario.fecha.asc()).all()])
    if not autorizado('comentarios:crear', propio, asignado):
        return negar()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict):
        return jsonify(error='Se espera un objeto JSON'), 400
    texto = str(d.get('texto', '')).strip()
    if not 1 <= len(texto) <= 1000:
        return jsonify(error='Comentario inválido'), 400
    db.session.add(Comentario(incidente_id=cid, autor_sub=g.sub, autor_usuario=nombre_actor(), texto=texto))
    auditar('comentarios:crear', f'caso:{cid}')
    db.session.commit()
    return jsonify(mensaje='Comentario agregado'), 201


@api.get('/operadores')
@requerir_autorizacion('casos:asignar')
def api_operadores():
    try:
        return jsonify(Directorio().listar_operadores())
    except ErrorDirectorio:
        return jsonify(error='Directorio no disponible'), 503


@api.put('/incidentes/<int:cid>/asignacion')
@requerir_autorizacion('casos:asignar')
def api_asignar(cid):
    caso = db.session.get(Incidente, cid)
    if not caso:
        return jsonify(error='No encontrado'), 404
    datos = request.get_json(silent=True)
    if not isinstance(datos, dict) or set(datos) != {'asignado_sub'}:
        return jsonify(error='Se requiere asignado_sub (identificador del operador o null)'), 400
    sub = datos['asignado_sub']
    if sub is not None and (not isinstance(sub, str) or not 1 <= len(sub.strip()) <= 160):
        return jsonify(error='Identificador inválido'), 400
    identidad = None
    if sub is not None:
        try:
            identidad = Directorio().obtener_operador(sub.strip())
        except ErrorDirectorio:
            return jsonify(error='Directorio no disponible; asignación sin cambios'), 503
        if identidad is None:
            return jsonify(error='El usuario no es un operador habilitado y elegible'), 400
    caso.asignado_sub = identidad['sub'] if identidad else None
    caso.asignado_usuario = identidad['username'] if identidad else None
    auditar('casos:asignar', f'caso:{cid}')
    db.session.commit()
    return jsonify(id=cid, asignado_sub=caso.asignado_sub, asignado_usuario=caso.asignado_usuario)


@api.get('/estadisticas')
def api_estadisticas():
    if not autorizado('estadisticas:leer'):
        return negar()
    if g.roles == {'ROL_INVITADO'}:
        # Agregados públicos sin detalles de usuarios ni de casos.
        return jsonify(visibilidad='publica', resueltos=Incidente.query.filter_by(estado='resuelto').count())
    q = Incidente.query
    q = limitar_consulta(q)
    valores = q.all()
    return jsonify(visibilidad='propia' if g.roles == {'ROL_USUARIO'} else 'asignada' if g.roles == {'ROL_OPERADOR'} else 'interna',
                   total=len(valores), abiertos=sum(x.estado == 'abierto' for x in valores),
                   en_revision=sum(x.estado == 'en_revision' for x in valores),
                   resueltos=sum(x.estado == 'resuelto' for x in valores),
                   criticos=sum(x.prioridad == 'critica' for x in valores),
                   por_prioridad={p: sum(x.prioridad == p for x in valores)
                                  for p in ('baja','media','alta','critica')})


@api.get('/auditoria')
@requerir_autorizacion('auditoria:leer')
def api_auditoria():
    return jsonify([{'id': x.id, 'accion': x.accion, 'recurso': x.recurso,
                     'actor_sub': x.actor_sub, 'actor_usuario': x.actor_usuario,
                     'fecha': x.fecha.isoformat() if x.fecha else ''}
                    for x in Auditoria.query.order_by(Auditoria.id.desc()).limit(100).all()])


@api.route('/config', methods=['GET', 'PUT'])
def api_config():
    action = 'config:leer' if request.method == 'GET' else 'config:editar'
    if not autorizado(action):
        return negar()
    cfg = db.session.get(Configuracion, 'alertas_habilitadas')
    if not cfg:
        return jsonify(error='Ejecuta flask init-db'), 503
    if request.method == 'PUT':
        d = request.get_json(silent=True) or {}
        if not isinstance(d, dict):
            return jsonify(error='Se espera un objeto JSON'), 400
        if set(d) != {'alertas_habilitadas'} or not isinstance(d['alertas_habilitadas'], bool):
            return jsonify(error='Se requiere alertas_habilitadas: boolean'), 400
        cfg.valor = str(d['alertas_habilitadas']).lower()
        auditar('config:editar', 'alertas_habilitadas')
        db.session.commit()
    return jsonify(alertas_habilitadas=cfg.valor == 'true')


app.register_blueprint(api)


@app.after_request
def cabeceras(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Cache-Control'] = 'no-store'
    if app.config['SESSION_COOKIE_SECURE']:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'

    # Politica de seguridad de contenido.
    response.headers['Content-Security-Policy'] = (
        "default-src 'none'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self'; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self' https://auth.lab.local:8443; "
        "manifest-src 'self'; "
        "worker-src 'none';"
    )

    return response


if __name__ == '__main__':
    # Solo en desarrollo local; Ubuntu usa gunicorn y Nginx.
    app.run(host='127.0.0.1', port=5000, debug=False, threaded=True)
