"""Pruebas de rechazo sin OIDC. No crea sesiones falsas ni usa credenciales reales.

Ejecutar con: python -m unittest discover -s tests -v
"""
import os
import unittest
import tempfile

# La prueba siempre usa una configuración sin Keycloak; no modifica .env del usuario.
_temp_db = tempfile.TemporaryDirectory()
os.environ['DATABASE_URL'] = 'sqlite:///' + _temp_db.name.replace('\\', '/') + '/test.db'
os.environ['SECRET_KEY'] = 'unicamente-para-pruebas-automatizadas-0123456789'
os.environ['COOKIE_SECURE'] = 'false'
os.environ['SESSION_CACHE_DIR'] = _temp_db.name + '/sessions'
os.environ['TRUST_NGINX_PROXY'] = 'false'
os.environ['OIDC_ISSUER'] = ''
os.environ['OIDC_CLIENT_SECRET'] = ''

from app import app  # noqa: E402


class TestBloqueosSinKeycloak(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        self.client = app.test_client()

    def test_portada_publica(self):
        respuesta = self.client.get('/')
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn(b'Security Raid', respuesta.data)

    def test_login_pendiente_devuelve_503(self):
        self.assertEqual(self.client.get('/login').status_code, 503)

    def test_dashboard_rechaza_sesion_no_autenticada(self):
        respuesta = self.client.get('/dashboard')
        self.assertEqual(respuesta.status_code, 302)
        self.assertTrue(respuesta.location.endswith('/'))

    def test_api_rechaza_get_sin_bearer(self):
        respuesta = self.client.get('/api/incidentes')
        self.assertEqual(respuesta.status_code, 401)

    def test_api_rechaza_post_sin_bearer(self):
        respuesta = self.client.post('/api/incidentes', json={
            'titulo': 'Prueba', 'descripcion': 'Sin token', 'prioridad': 'alta'
        })
        self.assertEqual(respuesta.status_code, 401)


if __name__ == '__main__':
    unittest.main()
