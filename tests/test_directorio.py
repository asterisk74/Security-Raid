"""Validación del destinatario sin credenciales ni conexión a Keycloak."""
import unittest
from unittest.mock import Mock
from directorio import Directorio


class TestDirectorio(unittest.TestCase):
    def setUp(self):
        self.directorio = Directorio.__new__(Directorio)
        self.directorio.consultar = Mock()
        self.usuario = {'id': 'op', 'username': 'operador.prueba', 'enabled': True}

    def test_rol_heredado_valido(self):
        self.directorio.consultar.side_effect = [self.usuario, [{'name':'rol_operador'}, {'name':'offline_access'}]]
        self.assertEqual(self.directorio.obtener_operador('op'), {'sub':'op','username':'operador.prueba'})

    def test_usuario_deshabilitado(self):
        self.directorio.consultar.return_value = dict(self.usuario, enabled=False)
        self.assertIsNone(self.directorio.obtener_operador('op'))
        self.assertEqual(self.directorio.consultar.call_count,1)

    def test_rol_incorrecto(self):
        self.directorio.consultar.side_effect = [self.usuario, [{'name':'rol_auditor'}]]
        self.assertIsNone(self.directorio.obtener_operador('op'))

    def test_roles_incompatibles(self):
        self.directorio.consultar.side_effect = [self.usuario, [{'name':'rol_operador'},{'name':'rol_admin'}]]
        self.assertIsNone(self.directorio.obtener_operador('op'))
