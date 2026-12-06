"""Firma RSA real con clave efímera y JWKS simulado solo durante las pruebas."""
import time
import unittest
from unittest.mock import Mock
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from middleware.authz import ValidadorAccessToken

class TestJWT(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.v=ValidadorAccessToken('', 'api', 'web')
        self.v.issuer='https://idp.test/realms/prueba'
        self.v.jwks=Mock()
        self.v.jwks.get_signing_key_from_jwt.return_value.key=self.key.public_key()
    def token(self, key=None, **changes):
        p={'iss':self.v.issuer,'aud':['api','account'],'azp':'web','exp':int(time.time())+300,'sub':'user','typ':'Bearer'}
        p.update(changes)
        return jwt.encode(p,key or self.key,algorithm='RS256')
    def test_firma_valida(self):
        self.assertEqual(self.v.verificar(self.token())['sub'],'user')
    def test_firma_invalida(self):
        self.assertIsNone(self.v.verificar(self.token(key=self.other)))
    def test_expirado(self):
        self.assertIsNone(self.v.verificar(self.token(exp=int(time.time())-60)))
    def test_audiencia_invalida(self):
        self.assertIsNone(self.v.verificar(self.token(aud='account')))
    def test_emisor_invalido(self):
        self.assertIsNone(self.v.verificar(self.token(iss='https://otro.test')))
    def test_id_token_rechazado(self):
        self.assertIsNone(self.v.verificar(self.token(typ='ID')))
    def test_cliente_incorrecto(self):
        self.assertIsNone(self.v.verificar(self.token(azp='otro')))
