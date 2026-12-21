# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <strong>Français</strong> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**Des preuves d'audit portables, respectueuses de la vie privée et à preuve de falsification pour les modèles, agents, outils et politiques d'IA.**

> Ce document est un résumé traduit du [README](README.md) anglais ; en cas de divergence, la version anglaise fait foi. Dernière synchronisation : 2026-12-21. Les améliorations de locuteurs natifs sont les bienvenues.

Beta · Apache-2.0 · Python 3.11 à 3.13 · Dernière version : [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## Présentation

AIAuditLog consigne, dans un format neutre vis-à-vis des fournisseurs, ce qu'un système d'IA a fait, pourquoi, quels modèles et politiques étaient en jeu, à quelles données et à quels outils il a accédé, et quel a été le résultat. Les preuves sont locales d'abord, en ajout seul, déterministes et adaptées à une revue en CI. Le paquet s'appelle `aiauditlog`, la commande `aiaudit` et l'import Python `ai_audit_log`.

Ce projet fait partie de l'écosystème [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) et s'utilise aussi seul. Linux of AI est un projet indépendant, ni affilié à la Linux Foundation, ni approuvé, ni parrainé par elle.

## Fonctionnalités

- Enveloppe d'événement JSON versionnée et export JSON Schema ; modèles typés pour le contexte IA, agents, outils, politiques, ontologies et bancs d'essai
- JSON canonique fondé sur la RFC 8785, empreintes SHA-256 par événement et chaînage de hachages optionnel pour détecter les falsifications
- Points de contrôle, signatures Ed25519 optionnelles de ces points et politiques de signature
- Stockage JSONL et index SQLite ; rotation des flux, exports compressés et aides à la migration de schéma
- Modes de confidentialité (`minimal` par défaut), masquage déterministe, filtrage des clés secrètes et export CSV protégé contre l'injection de formules
- `evidence_source` optionnel dans le schéma d'événement 1.1 (une déclaration, attested) et export hors ligne vers des fichiers OTLP/JSON (`aiaudit export-otlp`)

## Installation

```bash
python -m pip install aiauditlog
aiaudit --version
```

## Démarrage rapide

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## Limites

- Le chaînage de hachages rend les falsifications détectables, mais n'est pas immuable : un attaquant capable de réécrire tout le journal peut recalculer une chaîne non signée.
- Les signatures dépendent d'une bonne garde des clés ; l'outil n'établit pas l'identité réelle de l'acteur.
- L'index SQLite n'est pas inviolable et les horodatages dépendent de l'horloge système.
- Le masquage et la détection des secrets reposent sur des noms de clés et des motifs, et ne sont pas parfaits.
- Les enregistrements d'audit n'appliquent pas de politique et ne garantissent pas la justesse du modèle ; les correspondances réglementaires sont informatives et ne constituent pas un avis juridique.
- Le schéma peut évoluer avant la 1.0.

## Sécurité

Aucun avis de sécurité n'a été publié.

Pour signaler une vulnérabilité, utilisez **Report a vulnerability** dans l'onglet Security (signalement privé de vulnérabilités de GitHub), et non une issue publique. Voir [SECURITY.md](SECURITY.md).

## Documentation complète (en anglais)

Les commandes, la configuration, l'API et la liste complète des limites figurent dans le [README](README.md) anglais.

## Licence

Distribué sous [Apache License 2.0](LICENSE).
