# Análisis pasivo con OWASP ZAP 2.17.1

Sitio: `https://app.lab.local`. 13 endpoints identificados en cada análisis.

## Antes

| Alerta | Riesgo | Instancias |
|---|---|---|
| nginx Version with Known Vulnerabilities | High | 1 |
| Content Security Policy (CSP) Header Not Set | Medium | Systemic |
| Big Redirect Detected (Potential Sensitive Information Leak) | Low | 2 |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | Systemic |
| Information Disclosure - Sensitive Information in URL | Informational | 1 |
| Re-examine Cache-control Directives | Informational | Systemic |
| Session Management Response Identified | Informational | 6 |

## Después

| Alerta | Riesgo | Instancias |
|---|---|---|
| Information Disclosure - Sensitive Information in URL | Informational | 1 |
| Re-examine Cache-control Directives | Informational | Systemic |
| Session Management Response Identified | Informational | 6 |

**Reducción:** 7 → 3 tipos de alertas (57.14 %). 4 → 0 tipos de riesgo alto, medio o bajo.

Los informes originales se conservan en privado debido a los parámetros OIDC incluidos. Análisis pasivo, no escaneo activo; los informes registran 77 % de fallos de red globales. La desaparición de una alerta de versión no prueba que todos los CVE estén corregidos.
