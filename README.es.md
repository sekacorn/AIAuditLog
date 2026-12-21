# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <strong>Español</strong> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**Evidencia de auditoría portable, respetuosa con la privacidad y con evidencia de manipulación para modelos, agentes, herramientas y políticas de IA.**

> Este documento es un resumen traducido del [README](README.md) en inglés; en caso de diferencia, prevalece la versión en inglés. Última sincronización: 2026-12-21. Se agradecen mejoras de hablantes nativos.

Beta · Apache-2.0 · Python 3.11 a 3.13 · Última versión: [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## Resumen

AIAuditLog registra, en un formato neutral respecto al proveedor, qué hizo un sistema de IA, por qué, qué modelos y políticas intervinieron, a qué datos y herramientas accedió y cuál fue el resultado. La evidencia es local primero, solo de anexado, determinista y apta para revisarse en CI. El paquete es `aiauditlog`, el comando `aiaudit` y la importación de Python `ai_audit_log`.

Este proyecto forma parte del ecosistema [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) y se puede usar por separado. Linux of AI es un proyecto independiente y no está afiliado, respaldado ni patrocinado por la Linux Foundation.

## Funciones

- Sobre de eventos JSON versionado y exportación de JSON Schema; modelos tipados para el contexto de IA, agentes, herramientas, políticas, ontologías y benchmarks
- JSON canónico basado en RFC 8785, digests SHA-256 de cada evento y cadena de hashes opcional para evidenciar manipulaciones
- Puntos de control, firmas Ed25519 opcionales de los puntos de control y políticas de firma
- Almacenamiento JSONL e índice SQLite; rotación de flujos, exportaciones comprimidas y ayudas para migrar el esquema
- Modos de privacidad (`minimal` por defecto), redacción determinista, filtrado de claves secretas y exportación CSV protegida contra inyección de fórmulas
- `evidence_source` opcional en el esquema de eventos 1.1 (una declaración, attested) y exportación sin conexión a archivos OTLP/JSON (`aiaudit export-otlp`)

## Instalación

```bash
python -m pip install aiauditlog
aiaudit --version
```

## Inicio rápido

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## Limitaciones

- La cadena de hashes evidencia manipulaciones, pero no es inmutable: quien pueda reescribir todo el registro puede recalcular una cadena sin firmar.
- Las firmas dependen de una custodia segura de las claves; la herramienta no acredita la identidad real de quien actúa.
- El índice SQLite no es a prueba de manipulaciones y las marcas de tiempo dependen del reloj del sistema.
- La redacción y la detección de secretos se basan en nombres de claves y patrones, y no son perfectas.
- Los registros de auditoría no aplican políticas ni garantizan que el modelo acierte; las correspondencias con normativas son informativas y no constituyen asesoramiento legal.
- El esquema puede cambiar antes de la 1.0.

## Seguridad

No se ha publicado ningún aviso de seguridad.

Para informar de una vulnerabilidad, usa **Report a vulnerability** en la pestaña Security (informe privado de vulnerabilidades de GitHub), no un issue público. Consulta [SECURITY.md](SECURITY.md).

## Documentación completa (en inglés)

Los comandos, la configuración, la API y la lista completa de limitaciones están en el [README](README.md) en inglés.

## Licencia

Distribuido bajo la [Apache License 2.0](LICENSE).
