"""Pruebas con identidad simulada únicamente mediante mock, en SQLite temporal."""
import unittest
from unittest.mock import patch
from test_web_access import app
from app import db, Incidente, Auditoria
from directorio import ErrorDirectorio

SCOPES='incidentes:leer incidentes:escribir incidentes:borrar auditoria:leer config:admin'

def claims(rol, sub, scopes=SCOPES):
    return {'sub':sub,'realm_access':{'roles':[rol]},'scope':scopes,'preferred_username':sub}

class TestAPI(unittest.TestCase):
    def setUp(self):
        app.config['TESTING']=True
        with app.app_context():
            db.drop_all(); db.create_all()
            db.session.add_all([Incidente(id=1,titulo='Caso propio',descripcion='Caso de prueba',creador_sub='u1',creador_usuario='u1'),
                                Incidente(id=2,titulo='Caso ajeno',descripcion='Caso de prueba',creador_sub='u2',creador_usuario='u2',asignado_sub='op')])
            db.session.commit()
        self.client=app.test_client()
    def call(self, method, path, rol, sub, data=None, scopes=SCOPES):
        with patch('app.verificar_token_firmado', return_value=claims(rol, sub, scopes)):
            return self.client.open('/api'+path,method=method,headers={'Authorization':'Bearer simulado-en-test'},json=data)
    def test_usuario_listado_y_propiedad(self):
        r=self.call('GET','/incidentes','rol_usuario','u1')
        self.assertEqual(r.status_code,200)
        self.assertEqual([c['id'] for c in r.json],[1])
        self.assertEqual(self.call('GET','/incidentes/2','rol_usuario','u1').status_code,404)
    def test_operador_asignado_no_ajeno(self):
        self.assertEqual(self.call('PUT','/incidentes/2','rol_operador','op',{'estado':'resuelto'}).status_code,200)
        self.assertEqual(self.call('PUT','/incidentes/1','rol_operador','op',{'estado':'resuelto'}).status_code,403)
        r=self.call('GET','/estadisticas','rol_operador','op')
        self.assertEqual(r.json['total'],1)
    def test_auditor_solo_lectura(self):
        self.assertEqual(self.call('PUT','/incidentes/1','rol_auditor','aud',{'estado':'resuelto'}).status_code,403)
        self.assertEqual(self.call('GET','/auditoria','rol_auditor','aud').status_code,200)
    def test_admin_asigna(self):
        self.assertEqual(self.call('PUT','/incidentes/1/asignacion','rol_usuario','u1',{'asignado_sub':'op'}).status_code,403)
        with patch('app.Directorio') as directorio:
            directorio.return_value.obtener_operador.return_value={'sub':'op','username':'operador.prueba'}
            self.assertEqual(self.call('PUT','/incidentes/1/asignacion','rol_admin','admin',{'asignado_sub':'op'}).status_code,200)
        with app.app_context():
            self.assertEqual(db.session.get(Incidente,1).asignado_usuario,'operador.prueba')
        self.assertEqual(self.call('GET','/incidentes/1','rol_operador','op').status_code,200)
    def test_creacion_persistente_y_auditoria(self):
        r=self.call('POST','/incidentes','rol_usuario','u1',{'titulo':'Nuevo incidente','descripcion':'Descripción de prueba','prioridad':'alta'})
        self.assertEqual(r.status_code,201)
        with app.app_context():
            self.assertEqual(db.session.get(Incidente,r.json['id']).creador_sub,'u1')
            self.assertEqual(Auditoria.query.filter_by(accion='casos:crear').count(),1)
    def test_scope_faltante(self):
        self.assertEqual(self.call('DELETE','/incidentes/1','rol_admin','a',scopes='openid profile email').status_code,403)
    def test_invitado(self):
        self.assertEqual(self.call('GET','/incidentes','rol_invitado','i').status_code,403)
        self.assertEqual(self.call('GET','/estadisticas','rol_invitado','i').json['visibilidad'],'publica')
    def test_usuario_no_borra_aunque_tenga_scope(self):
        self.assertEqual(self.call('DELETE','/incidentes/1','rol_usuario','u1').status_code,403)

    def test_lista_operadores_autorizada(self):
        with patch('app.Directorio') as directorio:
            directorio.return_value.listar_operadores.return_value=[{'sub':'op','username':'operador.prueba'}]
            self.assertEqual(self.call('GET','/operadores','rol_operador','op').status_code,403)
            self.assertEqual(self.call('GET','/operadores','rol_admin','admin',scopes='openid').status_code,403)
            directorio.assert_not_called()
            r=self.call('GET','/operadores','rol_admin','admin')
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json,[{'sub':'op','username':'operador.prueba'}])

    def test_asignacion_invalida_conserva_anterior(self):
        with patch('app.Directorio') as directorio:
            directorio.return_value.obtener_operador.return_value=None
            r=self.call('PUT','/incidentes/2/asignacion','rol_admin','admin',{'asignado_sub':'aud'})
            self.assertEqual(r.status_code,400)
        with app.app_context():
            self.assertEqual(db.session.get(Incidente,2).asignado_sub,'op')
            self.assertEqual(Auditoria.query.count(),0)

    def test_directorio_no_disponible(self):
        with patch('app.Directorio',side_effect=ErrorDirectorio('sin conexión')):
            self.assertEqual(self.call('GET','/operadores','rol_admin','admin').status_code,503)
            self.assertEqual(self.call('PUT','/incidentes/2/asignacion','rol_admin','admin',{'asignado_sub':'otro'}).status_code,503)
        with app.app_context():
            self.assertEqual(db.session.get(Incidente,2).asignado_sub,'op')
            self.assertEqual(Auditoria.query.count(),0)

    def test_quitar_asignacion(self):
        with patch('app.Directorio') as directorio:
            r=self.call('PUT','/incidentes/2/asignacion','rol_admin','admin',{'asignado_sub':None})
            self.assertEqual(r.status_code,200)
            directorio.assert_not_called()
        self.assertEqual(self.call('GET','/incidentes/2','rol_operador','op').status_code,404)
        with app.app_context():
            self.assertIsNone(db.session.get(Incidente,2).asignado_usuario)

    def test_nombre_comentario_desde_token(self):
        r=self.call('POST','/incidentes/1/comentarios','rol_usuario','u1',{'texto':'Comentario','autor_usuario':'falso'})
        self.assertEqual(r.status_code,201)
        r=self.call('GET','/incidentes/1/comentarios','rol_usuario','u1')
        self.assertEqual(r.json[0]['autor_usuario'],'u1')
        self.assertEqual(r.json[0]['autor'],'u1')

    def test_auditoria_eliminacion_con_actor(self):
        self.assertEqual(self.call('DELETE','/incidentes/1','rol_admin','admin').status_code,204)
        r=self.call('GET','/auditoria','rol_auditor','aud')
        evento=r.json[0]
        self.assertEqual(evento['actor_sub'],'admin')
        self.assertEqual(evento['actor_usuario'],'admin')
        self.assertEqual(evento['accion'],'casos:borrar')
        self.assertEqual(evento['recurso'],'caso:1')
        self.assertEqual(self.call('GET','/auditoria','rol_operador','op').status_code,403)
