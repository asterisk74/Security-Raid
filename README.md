# 🛡️ Security Raid

**Proyecto semestral — Ciberseguridad II**  
Universidad Tecnológica de Panamá · Facultad de Ingeniería de Sistemas Computacionales · Grupo 1S3122

## 📖 Descripción

Security Raid es una aplicación web y API para la gestión de incidentes de seguridad. Integra OpenLDAP como directorio de usuarios y grupos con Keycloak como proveedor de identidad, OAuth 2.0 / OpenID Connect, MFA y autorización RBAC aplicada en Flask. El backend comprueba los permisos y el alcance por propiedad y asignación del incidente.

## 👥 Integrantes

- Andrés Dommar
- Samuel Orocú
- Dylan Pitti
- Gabriel Mendoza
- Johan Herrera

## 🧰 Tecnologías utilizadas

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white) ![Flask](https://img.shields.io/badge/Flask-000000?logo=flask&logoColor=white) ![Keycloak](https://img.shields.io/badge/Keycloak-4D4D4D?logo=keycloak&logoColor=white) ![Nginx](https://img.shields.io/badge/Nginx-009639?logo=nginx&logoColor=white) ![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?logo=ubuntu&logoColor=white) ![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?logo=wireshark&logoColor=white)

OpenLDAP · Authlib · Gunicorn · Tailscale · OWASP ZAP

## 🏗️ Arquitectura

![Arquitectura](evidencias/01_arquitectura_definitiva_del_laboratorio.png)

| Componente | Dirección del laboratorio |
|---|---|
| Aplicación | `https://app.lab.local/` |
| Keycloak | `https://auth.lab.local:8443/` |
| Realm | `Ciber-Seguridad` |
| Directorio | `dc=securityraid,dc=local` |
| Backend | `127.0.0.1:8000` (solo local) |
| Cliente web / audiencia | `app-web` / `cli-sgi-api-dev` |

## 🔐 Roles y control de acceso

| Rol | Alcance |
|---|---|
| `ROL_ADMIN` | Administración y gestión global; auditoría de lectura. |
| `ROL_AUDITOR` | Consulta global y auditoría, sin modificación. |
| `ROL_OPERADOR` | Incidentes propios o asignados, sin eliminación. |
| `ROL_USUARIO` | Reporte y gestión limitada de incidentes propios. |
| `ROL_INVITADO` | Estadísticas públicas, sin acceso a incidentes internos. |

## 📁 Estructura

El repositorio contiene el código fuente exportado del servidor al finalizar las remediaciones, junto con la documentación y las evidencias seleccionadas.

```text
Security-Raid/
├── README.md
├── .env.example
├── .gitignore
├── requirements.txt
├── app.py                   # Aplicación web, API, sesiones y auditoría
├── policy.py                # Roles, scopes y autorización por objeto
├── directorio.py            # Consulta de operadores en Keycloak
├── middleware/              # Validación de access tokens y autorización
├── templates/               # Vistas HTML
├── static/                  # CSS, JavaScript e icono
├── tests/                   # Pruebas automatizadas
├── pruebas_tokens.py        # Pruebas reales de tokens (históricas)
├── pruebas_rbac_reales.py   # Pruebas reales de autorización
├── pruebas_evidencias_finales.py
├── prueba_audiencia.py
├── verificar_directorio.py
├── configuracion/           # Identidad y Nginx (referencia)
├── documentacion/           # Resultados de seguridad
└── evidencias/              # Capturas y diagramas
```

## ⚙️ Despliegue y acceso

Requisitos: Python 3.10 o superior, OpenLDAP, Keycloak, Nginx, certificados de confianza y resolución de los dominios del laboratorio. Gunicorn se utiliza en Ubuntu. Las credenciales y certificados se generan en el entorno de instalación.

1. Configurar OpenLDAP y Keycloak con TLS según la [configuración de identidad](configuracion/identidad.md). Crear los usuarios, grupos, roles, scopes, clientes y audiencia correspondientes.
2. Desde la raíz del repositorio, crear el entorno virtual e instalar las dependencias en Ubuntu:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   chmod 600 .env
   ```

3. Generar una clave de sesión aleatoria (`python -c "import secrets; print(secrets.token_hex(32))"`) y editar `.env` de forma privada. Completar los secretos de `app-web` y `cli-sgi-directorio-dev`, las rutas de certificados y las URLs del entorno. No publicar los valores reales. El archivo de ejemplo no contiene credenciales.
4. Inicializar una base de datos nueva y ejecutar Gunicorn en la interfaz local:

   ```bash
   flask --app app init-db
   gunicorn --bind 127.0.0.1:8000 app:app
   ```

   En el servidor del proyecto se ejecuta mediante `security-raid.service`. Para una instalación nueva, revisar el usuario del servicio, el directorio de trabajo y `EnvironmentFile`.
5. Configurar Nginx en HTTPS utilizando [la configuración de referencia](configuracion/nginx-security-raid.conf.example). Revisar las rutas de certificados y permisos antes de aplicar. Verificar con `sudo nginx -t` antes de recargar el servicio.
6. En el laboratorio, verificar conectividad Tailscale y resolución de `app.lab.local` y `auth.lab.local`. Las direcciones corresponden a una red privada de pruebas, no a un sitio público.

Los archivos de configuración son referencias y no un instalador completo del servidor. No se incluyen exportaciones del realm, la base de datos, sesiones, certificados ni claves privadas. La instalación en otro entorno necesita adaptar DNS, certificados, secretos y servicios.

### Rutas principales de la API

| Método | Recurso |
|---|---|
| GET / POST | `/api/incidentes` |
| GET / PUT / DELETE | `/api/incidentes/{id}` |
| GET / POST | `/api/incidentes/{id}/comentarios` |
| GET | `/api/estadisticas`, `/api/auditoria` |
| GET / PUT | `/api/config` |

## 🧪 Pruebas y resultados

- Autenticación OIDC + PKCE S256, TOTP, bloqueo temporal y rotación de tokens.
- API: HTTP 401 sin token, con token expirado o firma alterada; HTTP 403 ante permisos insuficientes; HTTP 404 para incidente ajeno.
- 40 pruebas automatizadas aprobadas antes de las últimas remediaciones. Ejecutar las pruebas en entorno aislado; no utilizar la base de datos real. Los scripts de tokens históricos pueden requerir adaptación debido a la retirada de callbacks HTTP locales.
- Wireshark: HTTPS y LDAP con StartTLS en el tráfico observado.
- OWASP ZAP: evaluación pasiva de 13 endpoints, antes y después.

| Nivel | Antes | Después |
|---|---:|---:|
| Alto | 1 | 0 |
| Medio | 1 | 0 |
| Bajo | 2 | 0 |
| Informativo | 3 | 3 |
| **Total de tipos de alertas** | **7** | **3** |

Reducción de 57.14 % en tipos de alertas. No es un escaneo activo ni una garantía de ausencia de vulnerabilidades. Consultar [resultados ZAP](documentacion/zap-resultados.md), [extracto inicial](documentacion/zap-antes-extracto.html) y [extracto final](documentacion/zap-despues-extracto.html).

### Ejecución de pruebas automatizadas

Con las dependencias instaladas, desde una copia de desarrollo aislada (sin `.env` de producción):

```bash
python -m unittest discover -s tests -v
```

Los scripts de pruebas reales se conservan tal como fueron exportados. `pruebas_tokens.py`, `pruebas_rbac_reales.py` y `pruebas_evidencias_finales.py` utilizan un callback local que ya no está autorizado en el cliente web definitivo. Para repetir esas pruebas se necesita un cliente de pruebas separado con PKCE y audiencia/roles adecuados, o adaptar el procedimiento de autenticación; no volver a habilitar redirecciones HTTP en el cliente de producción. Los scripts también dependen de las rutas de certificados y direcciones del laboratorio; algunas pruebas RBAC realizan operaciones sobre incidentes desechables. Consultar [notas de reproducción](documentacion/pruebas.md).

## 📸 Evidencias

![Portada de Security Raid](evidencias/11_portada_de_security_raid.png)

[Índice de las 39 imágenes y diagramas seleccionados](evidencias/INDICE.md). Los informes HTML originales y las capturas que contienen credenciales, claves, hashes de contraseña o tokens completos deben conservarse fuera del repositorio.

## 📚 Referencias

- [Keycloak](https://www.keycloak.org/documentation)
- [OpenLDAP](https://www.openldap.org/doc/admin/)
- [RFC 7636: PKCE](https://www.rfc-editor.org/rfc/rfc7636)
- [OWASP ZAP](https://www.zaproxy.org/docs/)
- [Wireshark](https://www.wireshark.org/docs/)
