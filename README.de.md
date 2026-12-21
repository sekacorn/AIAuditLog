# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <strong>Deutsch</strong> ·
  <a href="README.ar.md">العربية</a>
</p>

**Portable, datenschutzbewusste und manipulationserkennbare Audit-Nachweise für KI-Modelle, Agenten, Werkzeuge und Richtlinien.**

> Dieses Dokument ist eine übersetzte Zusammenfassung der englischen [README](README.md); maßgeblich ist die englische Fassung. Zuletzt abgeglichen: 2026-12-21. Verbesserungen von Muttersprachlern sind willkommen.

Beta · Apache-2.0 · Python 3.11 bis 3.13 · Neueste Version: [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## Überblick

AIAuditLog hält in einem anbieterneutralen Format fest, was ein KI-System getan hat, warum, welche Modelle und Richtlinien beteiligt waren, auf welche Daten und Werkzeuge es zugegriffen hat und mit welchem Ergebnis. Die Nachweise sind local-first, nur anhängend, deterministisch und für die Prüfung in der CI geeignet. Das Paket heißt `aiauditlog`, der Befehl `aiaudit` und der Python-Import `ai_audit_log`.

Dieses Projekt gehört zum Ökosystem [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) und ist auch einzeln nutzbar. Linux of AI ist ein unabhängiges Projekt und steht in keiner Verbindung zur Linux Foundation; es wird von ihr weder unterstützt noch gesponsert.

## Funktionen

- Versionierter JSON-Ereignisumschlag und JSON-Schema-Export; typisierte Modelle für KI-, Agenten-, Werkzeug-, Richtlinien-, Ontologie- und Benchmark-Kontext
- Kanonisches JSON nach RFC 8785, SHA-256-Digests pro Ereignis und optionale Hash-Kette zur Manipulationserkennung
- Checkpoints, optionale Ed25519-Signaturen der Checkpoints und Signaturrichtlinien
- JSONL-Speicherung und SQLite-Index; Stream-Rotation, komprimierte Exporte und Hilfen zur Schema-Migration
- Datenschutzmodi (Standard `minimal`), deterministische Schwärzung, Filterung geheimer Schlüssel und gegen Formel-Injection geschützter CSV-Export
- Optionales `evidence_source` im Ereignisschema 1.1 (eine Erklärung, attested) und Offline-Export in OTLP/JSON-Dateien (`aiaudit export-otlp`)

## Installation

```bash
python -m pip install aiauditlog
aiaudit --version
```

## Schnellstart

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## Grenzen

- Die Hash-Kette macht Manipulationen erkennbar, ist aber nicht unveränderlich: Wer das ganze Log neu schreiben kann, kann eine unsignierte Kette neu berechnen.
- Signaturen hängen von einer sicheren Schlüsselverwahrung ab; das Werkzeug weist nicht die reale Identität des Handelnden nach.
- Der SQLite-Index ist nicht manipulationssicher, und Zeitstempel hängen von der Systemuhr ab.
- Schwärzung und Erkennung von Geheimnissen beruhen auf Schlüsselnamen und Mustern und sind nicht perfekt.
- Audit-Einträge setzen keine Richtlinien durch und garantieren keine korrekten Modellausgaben; Zuordnungen zu Vorschriften dienen nur der Information und sind keine Rechtsberatung.
- Das Schema kann sich vor 1.0 noch ändern.

## Sicherheit

Es wurden keine Sicherheitshinweise veröffentlicht.

Melden Sie eine Schwachstelle über **Report a vulnerability** im Security-Tab (private Schwachstellenmeldung von GitHub), nicht über ein öffentliches Issue. Siehe [SECURITY.md](SECURITY.md).

## Vollständige Dokumentation (Englisch)

Befehle, Konfiguration, API und die vollständige Liste der Grenzen stehen in der englischen [README](README.md).

## Lizenz

Veröffentlicht unter der [Apache License 2.0](LICENSE).
