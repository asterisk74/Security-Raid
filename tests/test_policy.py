import unittest
from policy import campos_editables, puede, roles_de_claims

READ={'incidentes:leer'}
WRITE={'incidentes:escribir'}

class TestPermisos(unittest.TestCase):
    def test_denegacion_por_defecto(self):
        self.assertFalse(puede({'ROL_ADMIN'}, 'accion:inventada', scopes=READ))
        self.assertFalse(puede(set(), 'casos:leer', scopes=READ))
    def test_usuario_lee_propio_no_ajeno(self):
        self.assertTrue(puede({'ROL_USUARIO'}, 'casos:leer', True, scopes=READ))
        self.assertFalse(puede({'ROL_USUARIO'}, 'casos:leer', False, scopes=READ))
    def test_usuario_no_borra(self):
        self.assertFalse(puede({'ROL_USUARIO'}, 'casos:borrar', True, scopes={'incidentes:borrar'}))
    def test_auditor_no_modifica(self):
        self.assertTrue(puede({'ROL_AUDITOR'}, 'casos:leer', scopes=READ))
        self.assertFalse(puede({'ROL_AUDITOR'}, 'casos:editar', True, scopes=WRITE))
    def test_operador_propiedad_asignacion(self):
        self.assertTrue(puede({'ROL_OPERADOR'}, 'casos:editar', True, scopes=WRITE))
        self.assertTrue(puede({'ROL_OPERADOR'}, 'casos:editar', False, True, scopes=WRITE))
        self.assertFalse(puede({'ROL_OPERADOR'}, 'casos:editar', False, False, scopes=WRITE))
        self.assertFalse(puede({'ROL_OPERADOR'}, 'config:leer', scopes={'config:admin'}))
    def test_usuario_no_modifica_estado(self):
        self.assertNotIn('estado', campos_editables({'ROL_USUARIO'}, True, scopes=WRITE))
    def test_roles_validos(self):
        self.assertEqual(roles_de_claims({'realm_access':{'roles':['rol_operador','offline_access','admin','usuario']}}), {'ROL_OPERADOR'})
    def test_scope_obligatorio(self):
        self.assertFalse(puede({'ROL_ADMIN'}, 'casos:borrar', scopes=READ))
    def test_roles_multiples_denegados(self):
        self.assertFalse(puede({'ROL_ADMIN','ROL_USUARIO'}, 'casos:leer', scopes=READ))
    def test_invitado_solo_resumen(self):
        self.assertFalse(puede({'ROL_INVITADO'}, 'casos:leer', True, scopes=READ))
        self.assertTrue(puede({'ROL_INVITADO'}, 'estadisticas:leer', scopes=READ))
