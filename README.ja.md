# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <strong>日本語</strong> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**AI のモデル、エージェント、ツール、ポリシーのための、ポータブルでプライバシーに配慮した改ざん検知可能な監査証拠。**

> この文書は英語版 [README](README.md) の翻訳による要約です。内容は英語版が優先されます。最終同期日：2026-12-21。ネイティブ話者による改善を歓迎します。

Beta · Apache-2.0 · Python 3.11〜3.13 · 最新版：[![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## 概要

AIAuditLog は、AI システムが何をしたか、なぜそうしたか、どのモデルとポリシーが関わったか、どのデータとツールにアクセスしたか、結果がどうだったかを、ベンダー中立な形式で記録します。証拠はローカルファーストで追記型、決定論的であり、CI でのレビューに向いています。パッケージ名は `aiauditlog`、コマンドは `aiaudit`、Python のインポート名は `ai_audit_log` です。

このプロジェクトは [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) エコシステムの一部で、単独でも利用できます。Linux of AI は独立したオープンソースプロジェクトであり、Linux Foundation との提携・承認・後援の関係はありません。

## 機能

- バージョン付きの JSON イベントエンベロープと JSON Schema のエクスポート。AI、エージェント、ツール、ポリシー、オントロジー、ベンチマークの文脈を表す型付きモデル
- RFC 8785 に基づく正規化 JSON、SHA-256 のイベントダイジェスト、改ざん検知のための任意のハッシュチェーン
- チェックポイント、任意の Ed25519 チェックポイント署名、署名ポリシー
- JSONL ストレージと SQLite インデックス。ストリームのローテーション、圧縮エクスポート、スキーマ移行の補助
- プライバシーモード（デフォルトは `minimal`）、決定論的なマスキング、秘密キーのフィルタリング、数式インジェクション対策済みの CSV エクスポート
- イベントスキーマ 1.1 の任意フィールド `evidence_source`（申告であり attested）と、オフラインの OTLP/JSON ファイルエクスポート（`aiaudit export-otlp`）

## インストール

```bash
python -m pip install aiauditlog
aiaudit --version
```

## クイックスタート

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## 制限事項

- ハッシュチェーンは改ざん検知（tamper-evident）であり、不変ではありません。ログ全体を書き換えられる攻撃者は、署名のないチェーンを再計算できます。
- 署名の信頼性は鍵の管理に依存します。現実の行為者の身元は証明しません。
- SQLite インデックスは改ざん防止ではなく、タイムスタンプはシステム時計に依存します。
- マスキングと秘密情報の検出はキー名とパターンに基づくもので、完全ではありません。
- 監査記録はポリシーを強制せず、モデルの正しさも保証しません。コンプライアンスへの対応付けは参考情報であり、法的助言ではありません。
- 1.0 までにスキーマが変わる可能性があります。

## セキュリティ

公開済みのセキュリティアドバイザリはありません。

脆弱性は Security タブの **Report a vulnerability**（GitHub の非公開脆弱性報告）からご報告ください。公開 issue は使わないでください。詳しくは [SECURITY.md](SECURITY.md) をご覧ください。

## 完全なドキュメント（英語）

コマンド、設定、API、制限事項の全体は英語版 [README](README.md) をご覧ください。

## ライセンス

[Apache License 2.0](LICENSE) で提供されています。
