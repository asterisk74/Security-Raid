"""Política RBAC de integración: matriz de Johan, alcance por objeto y scopes.
Los nombres actuales del IdP se traducen mediante lista explícita; sin aliases genéricos.
"""
ROLES = frozenset({'ROL_ADMIN','ROL_OPERADOR','ROL_AUDITOR','ROL_USUARIO','ROL_INVITADO'})
ALIASES = {r.lower(): r for r in ROLES} | {r: r for r in ROLES}


def roles_de_claims(claims):
    realm = claims.get('realm_access')
    roles = realm.get('roles', []) if isinstance(realm, dict) else []
    return {ALIASES[r] for r in roles if isinstance(r, str) and r in ALIASES} if isinstance(roles, list) else set()


def scopes_de_claims(claims):
    valor = claims.get('scope', '')
    return set(valor.split()) if isinstance(valor, str) else set()


# Scopes de la matriz, traducidos a la nomenclatura de la guía.
SCOPES = {
    'casos:listar':'incidentes:leer', 'casos:leer':'incidentes:leer',
    'casos:crear':'incidentes:escribir', 'casos:editar':'incidentes:escribir',
    'casos:borrar':'incidentes:borrar', 'comentarios:crear':'incidentes:escribir',
    'estadisticas:leer':'incidentes:leer', 'auditoria:leer':'auditoria:leer',
    'config:leer':'config:admin', 'config:editar':'config:admin', 'casos:asignar':'config:admin',
}


def puede(roles, accion, propietario=False, asignado=False, *, scopes=()):
    """Rol Y scope; alcance limitado por propietario/asignado. Un rol de aplicación por cuenta."""
    r = set(roles).intersection(ROLES)
    if len(r) != 1 or SCOPES.get(accion) not in scopes:
        return False
    rol = next(iter(r))
    if rol == 'ROL_ADMIN':
        return accion in SCOPES
    if rol == 'ROL_AUDITOR':
        return accion in {'casos:listar','casos:leer','estadisticas:leer','auditoria:leer'}
    if rol == 'ROL_INVITADO':
        return accion == 'estadisticas:leer'  # Resumen público, no detalles.
    if rol in {'ROL_USUARIO','ROL_OPERADOR'}:
        if accion in {'casos:listar','casos:crear','estadisticas:leer'}:
            return True
        alcance = propietario or (rol == 'ROL_OPERADOR' and asignado)
        return alcance and accion in {'casos:leer','casos:editar','comentarios:crear'}
    return False


def campos_editables(roles, propietario=False, asignado=False, *, scopes=()):
    if not puede(roles, 'casos:editar', propietario, asignado, scopes=scopes):
        return set()
    if set(roles) & {'ROL_ADMIN','ROL_OPERADOR'}:
        return {'titulo','descripcion','estado','prioridad'}
    return {'titulo','descripcion'}
