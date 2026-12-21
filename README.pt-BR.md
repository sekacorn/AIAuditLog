# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <strong>Português (Brasil)</strong> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**Evidência de auditoria portável, atenta à privacidade e com evidência de adulteração para modelos, agentes, ferramentas e políticas de IA.**

> Este documento é um resumo traduzido do [README](README.md) em inglês; em caso de divergência, vale a versão em inglês. Última sincronização: 2026-12-21. Melhorias de falantes nativos são bem-vindas.

Beta · Apache-2.0 · Python 3.11 a 3.13 · Versão mais recente: [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## Visão geral

AIAuditLog registra, em um formato neutro em relação a fornecedores, o que um sistema de IA fez, por quê, quais modelos e políticas estavam envolvidos, quais dados e ferramentas foram acessados e qual foi o resultado. A evidência é local em primeiro lugar, apenas de acréscimo, determinística e adequada para revisão em CI. O pacote é `aiauditlog`, o comando é `aiaudit` e a importação Python é `ai_audit_log`.

Este projeto faz parte do ecossistema [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) e pode ser usado de forma independente. Linux of AI é um projeto independente e não é afiliado, endossado nem patrocinado pela Linux Foundation.

## Recursos

- Envelope de eventos JSON versionado e exportação de JSON Schema; modelos tipados para o contexto de IA, agentes, ferramentas, políticas, ontologias e benchmarks
- JSON canônico baseado na RFC 8785, digests SHA-256 por evento e cadeia de hashes opcional para evidenciar adulterações
- Checkpoints, assinaturas Ed25519 opcionais dos checkpoints e políticas de assinatura
- Armazenamento JSONL e índice SQLite; rotação de fluxos, exportações compactadas e auxiliares de migração de esquema
- Modos de privacidade (`minimal` por padrão), mascaramento determinístico, filtragem de chaves secretas e exportação CSV protegida contra injeção de fórmulas
- `evidence_source` opcional no esquema de eventos 1.1 (uma declaração, attested) e exportação offline para arquivos OTLP/JSON (`aiaudit export-otlp`)

## Instalação

```bash
python -m pip install aiauditlog
aiaudit --version
```

## Início rápido

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## Limitações

- A cadeia de hashes evidencia adulterações, mas não é imutável: quem consegue reescrever o log inteiro pode recalcular uma cadeia não assinada.
- As assinaturas dependem da guarda segura das chaves; a ferramenta não comprova a identidade real de quem age.
- O índice SQLite não é à prova de adulteração e os carimbos de tempo dependem do relógio do sistema.
- O mascaramento e a detecção de segredos se baseiam em nomes de chaves e padrões e não são perfeitos.
- Registros de auditoria não aplicam políticas nem garantem que o modelo esteja correto; mapeamentos de conformidade são informativos e não constituem aconselhamento jurídico.
- O esquema pode mudar antes da 1.0.

## Segurança

Nenhum aviso de segurança foi publicado.

Para relatar uma vulnerabilidade, use **Report a vulnerability** na aba Security (relato privado de vulnerabilidades do GitHub), não uma issue pública. Veja [SECURITY.md](SECURITY.md).

## Documentação completa (em inglês)

Os comandos, a configuração, a API e a lista completa de limitações estão no [README](README.md) em inglês.

## Licença

Distribuído sob a [Apache License 2.0](LICENSE).
