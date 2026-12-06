# Reproducción de pruebas

La evidencia de 40 pruebas automatizadas exitosas corresponde a la versión anterior a las últimas remediaciones de ZAP. Para ejecutar el conjunto nuevamente, utilizar una copia de desarrollo sin `.env` real, instalar `requirements.txt` y ejecutar `python -m unittest discover -s tests -v`. Los módulos de pruebas aíslan la base de datos y las sesiones; no requieren autenticación real.

Los programas `pruebas_tokens.py`, `pruebas_rbac_reales.py`, `pruebas_evidencias_finales.py`, `prueba_audiencia.py` y `verificar_directorio.py` son herramientas de las pruebas reales. No ejecutar contra datos de producción. Las pruebas de escritura requieren incidentes desechables. El callback local de `pruebas_tokens.py` se retiró de `app-web` durante el endurecimiento; los scripts que reutilizan ese flujo no funcionan sin adaptar su configuración a un cliente de laboratorio autorizado. No se debe reducir la seguridad del cliente web para repetir las pruebas. Mantener validación TLS y no compartir las URLs temporales ni los tokens.

El código Python, HTML, CSS y JavaScript de la aplicación se conserva sin cambios respecto al ZIP exportado. La plantilla `.env.example` se complementó con las variables del cliente de directorio. No incluye sus secretos.
