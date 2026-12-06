# Configuración de identidad (referencia del laboratorio)

- OpenLDAP: `dc=securityraid,dc=local`; OU Invitados, Usuarios, Operaciones, Auditoria, Administracion, Grupos, Servicios, Politicas.
- Federación `Security Raid LDAP`: `ldap://127.0.0.1:389`, StartTLS habilitado, READ_ONLY, búsqueda Subtree, `uid`, `entryUUID`, cuenta `cn=svc-keycloak,ou=Servicios,dc=securityraid,dc=local`. No se incluye su contraseña.
- Mapper `securityraid-groups`: group-ldap-mapper, `ou=Grupos,dc=securityraid,dc=local`, `cn`, groupOfNames, member (DN), READ_ONLY.
- ppolicy: política predeterminada con mínimo 12 y últimas 5; ACL de `pwdHistory` restringida. Bloqueo temporal en Keycloak tras 5 intentos.
- Realm `Ciber-Seguridad`. Cliente confidencial `app-web`, Standard Flow, PKCE S256; Implicit y Direct Access Grants deshabilitados. Redirect URI: `https://app.lab.local/auth/callback`; logout: `https://app.lab.local` y `https://app.lab.local/`.
- Issuer: `https://auth.lab.local:8443/realms/Ciber-Seguridad`; audiencia API `cli-sgi-api-dev`; cliente de directorio `cli-sgi-directorio-dev`.
- Flujo `browser-security-raid` asignado a `app-web`: TOTP requerido para `ROL_ADMIN` y `ROL_AUDITOR` en autenticación nueva por formularios; OTP general para otros usuarios con credencial configurada. Se mantienen las acciones requeridas que correspondan.
- Access token 300 s; rotación de refresh token; eventos de usuario y administración.

Los valores son una referencia de configuración, no un export completo del realm o del directorio. Crear credenciales y certificados propios en una instalación nueva.
