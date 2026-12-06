"""Middleware RBAC integrado a partir de la propuesta de Gabriel.
Valida RS256 y los claims antes de autorizar; no acepta JWT de desarrollo.
"""
import ssl
from functools import wraps
import jwt
from jwt import PyJWKClient
from flask import g, jsonify, request
from policy import roles_de_claims, scopes_de_claims, puede


class ValidadorAccessToken:
    def __init__(self, issuer, audience, client_id, ca_bundle=None):
        self.issuer = issuer
        self.audience = audience
        self.client_id = client_id
        self.jwks = PyJWKClient(f'{issuer}/protocol/openid-connect/certs',
                               ssl_context=ssl.create_default_context(cafile=ca_bundle), timeout=8) if issuer else None

    def verificar(self, raw):
        if not raw or not self.jwks:
            return None
        try:
            if jwt.get_unverified_header(raw).get('alg') != 'RS256':
                return None
            key = self.jwks.get_signing_key_from_jwt(raw).key
            claims = jwt.decode(raw, key, algorithms=['RS256'], audience=self.audience,
                                issuer=self.issuer, options={'require':['iss','aud','exp','sub']})
            # Keycloak emite typ=Bearer en access tokens. No aceptar ID tokens.
            if claims.get('typ') != 'Bearer' or claims.get('azp') != self.client_id:
                return None
            if not isinstance(claims.get('sub'), str) or not claims['sub']:
                return None
            return claims
        except (jwt.PyJWTError, OSError, ValueError, TypeError):
            return None


def autenticar_peticion(verificar):
    header = request.headers.get('Authorization', '')
    tipo, _, raw = header.partition(' ')
    claims = verificar(raw.strip()) if tipo.lower() == 'bearer' and raw.strip() else None
    if not claims:
        return jsonify(error='Token Bearer ausente, inválido o expirado'), 401
    g.claims = claims
    g.roles = roles_de_claims(claims)
    g.scopes = scopes_de_claims(claims)
    g.sub = g.usuario_sub = claims['sub']
    if len(g.roles) != 1:
        return jsonify(error='Se requiere un único rol de aplicación autorizado'), 403


def autorizado(accion, propietario=False, asignado=False):
    return puede(g.roles, accion, propietario, asignado, scopes=g.scopes)


def requerir_autorizacion(accion):
    """Para acciones que no dependen de un objeto; autenticación en before_request."""
    def decorador(fn):
        @wraps(fn)
        def envoltura(*args, **kwargs):
            if not autorizado(accion):
                return jsonify(error='No autorizado para esta operación'), 403
            return fn(*args, **kwargs)
        return envoltura
    return decorador
