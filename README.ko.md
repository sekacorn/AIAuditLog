# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <strong>한국어</strong> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**AI 모델, 에이전트, 도구, 정책을 위한 이식 가능하고 개인정보를 고려한 변조 감지 감사 증거.**

> 이 문서는 영어 [README](README.md)를 번역한 요약본이며, 내용은 영어판이 우선합니다. 마지막 동기화: 2026-12-21. 원어민의 번역 개선을 환영합니다.

Beta · Apache-2.0 · Python 3.11~3.13 · 최신 버전: [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## 개요

AIAuditLog는 AI 시스템이 무엇을 했는지, 왜 그렇게 했는지, 어떤 모델과 정책이 관여했는지, 어떤 데이터와 도구에 접근했는지, 결과가 어땠는지를 벤더 중립적인 형식으로 기록합니다. 증거는 로컬 우선, 추가 전용, 결정론적이며 CI에서 검토하기에 적합합니다. 패키지 이름은 `aiauditlog`, 명령어는 `aiaudit`, Python 임포트 이름은 `ai_audit_log`입니다.

이 프로젝트는 [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) 생태계의 일부이며 단독으로도 사용할 수 있습니다. Linux of AI는 독립 오픈소스 프로젝트로, Linux Foundation과 제휴, 보증, 후원 관계가 없습니다.

## 기능

- 버전이 지정된 JSON 이벤트 엔벨로프와 JSON Schema 내보내기, AI·에이전트·도구·정책·온톨로지·벤치마크 맥락을 위한 타입 모델
- RFC 8785 기반 정규화 JSON, SHA-256 이벤트 다이제스트, 변조 감지를 위한 선택적 해시 체인
- 체크포인트, 선택적 Ed25519 체크포인트 서명과 서명 정책
- JSONL 저장소와 SQLite 인덱스, 스트림 로테이션, 압축 내보내기, 스키마 마이그레이션 도우미
- 개인정보 모드(기본값 `minimal`), 결정론적 마스킹, 비밀 키 필터링, 수식 인젝션에 안전한 CSV 내보내기
- 이벤트 스키마 1.1의 선택적 `evidence_source`(진술이며 attested)와 오프라인 OTLP/JSON 파일 내보내기(`aiaudit export-otlp`)

## 설치

```bash
python -m pip install aiauditlog
aiaudit --version
```

## 빠른 시작

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## 한계

- 해시 체인은 변조 감지(tamper-evident)일 뿐 불변이 아닙니다. 로그 전체를 다시 쓸 수 있는 공격자는 서명되지 않은 체인을 다시 계산할 수 있습니다.
- 서명의 신뢰도는 키 보관에 달려 있으며, 실제 행위자의 신원을 증명하지 않습니다.
- SQLite 인덱스는 변조 방지가 아니며, 타임스탬프는 시스템 시계에 의존합니다.
- 마스킹과 비밀 정보 탐지는 키 이름과 패턴 기반이라 완벽하지 않습니다.
- 감사 기록은 정책을 집행하지 않고 모델의 정확성도 보장하지 않습니다. 규정 준수 매핑은 참고용이며 법률 자문이 아닙니다.
- 1.0 이전에 스키마가 바뀔 수 있습니다.

## 보안

공개된 보안 권고가 없습니다.

취약점은 Security 탭의 **Report a vulnerability**(GitHub 비공개 취약점 보고)로 알려 주세요. 공개 issue는 사용하지 마세요. 자세한 내용은 [SECURITY.md](SECURITY.md)를 참고하세요.

## 전체 문서 (영어)

명령어, 설정, API, 전체 한계 목록은 영어 [README](README.md)를 참고하세요.

## 라이선스

[Apache License 2.0](LICENSE)을 따릅니다.
