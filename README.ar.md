# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <strong>العربية</strong>
</p>

<div dir="rtl">

**أدلة تدقيق قابلة للنقل ومراعية للخصوصية وكاشفة للتلاعب، لنماذج الذكاء الاصطناعي ووكلائه وأدواته وسياساته.**

> هذا المستند ملخص مترجم لملف [README](README.md) الإنجليزي، والنسخة الإنجليزية هي المرجع عند أي اختلاف. آخر مزامنة: 2026-12-21. نرحب بتحسينات المتحدثين الأصليين.

إصدار تجريبي (Beta) · Apache-2.0 · Python 3.11–3.13 · أحدث إصدار: [![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## نظرة عامة

يسجّل AIAuditLog بتنسيق محايد تجاه المزوّدين ما فعله نظام الذكاء الاصطناعي ولماذا، والنماذج والسياسات المعنية، والبيانات والأدوات التي وصل إليها، والنتيجة. الأدلة محلية أولًا، وتُضاف ولا تُعدَّل، وحتمية، ومناسبة للمراجعة في CI. اسم الحزمة `aiauditlog`، والأمر `aiaudit`، واسم الاستيراد في Python هو `ai_audit_log`.

هذا المشروع جزء من منظومة [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) ويمكن استخدامه وحده. Linux of AI مشروع مستقل مفتوح المصدر، وليس تابعًا لمؤسسة Linux Foundation ولا معتمدًا أو مدعومًا منها.

## الميزات

- غلاف أحداث JSON ذو إصدار وتصدير JSON Schema، ونماذج مُنمَّطة لسياق الذكاء الاصطناعي والوكلاء والأدوات والسياسات والأنطولوجيا والقياس
- JSON قانوني وفق RFC 8785، وبصمات SHA-256 لكل حدث، وسلسلة تجزئة اختيارية لكشف التلاعب
- نقاط تحقق مع توقيعات Ed25519 اختيارية وسياسات توقيع
- تخزين JSONL وفهرس SQLite، وتدوير السجلات، وتصدير مضغوط، وأدوات لترحيل المخطط
- أوضاع للخصوصية (الافتراضي `minimal`)، وحجب حتمي، وتصفية المفاتيح السرية، وتصدير CSV محمي من حقن الصيغ
- حقل `evidence_source` اختياري في مخطط الأحداث 1.1 (وهو إفادة مُصرَّح بها، attested)، وتصدير غير متصل إلى ملفات OTLP/JSON عبر `aiaudit export-otlp`

## التثبيت

</div>

```bash
python -m pip install aiauditlog
aiaudit --version
```

<div dir="rtl">

## بدء سريع

</div>

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

<div dir="rtl">

## القيود والحدود

- سلسلة التجزئة تكشف التلاعب لكنها لا تجعل السجل غير قابل للتغيير؛ من يستطيع إعادة كتابة السجل كله يستطيع إعادة حساب سلسلة غير موقّعة.
- تعتمد موثوقية التوقيعات على حفظ المفاتيح بأمان، ولا تُثبت الأداة الهوية الحقيقية للفاعل.
- فهرس SQLite غير محمي من التلاعب، والطوابع الزمنية تعتمد على ساعة النظام.
- الحجب وكشف الأسرار يعتمدان على أسماء المفاتيح والأنماط، وليسا مثاليين.
- سجلات التدقيق لا تفرض السياسات ولا تضمن صحة مخرجات النموذج، والربط بالأطر التنظيمية للإرشاد فقط وليس استشارة قانونية.
- قد يتغير المخطط قبل 1.0.

## الأمان

لم يُنشر أي تنبيه أمني حتى الآن.

للإبلاغ عن ثغرة، استخدم **Report a vulnerability** في تبويب Security (الإبلاغ الخاص عن الثغرات في GitHub)، ولا تفتح issue علنيًا. راجع [SECURITY.md](SECURITY.md).

## التوثيق الكامل (بالإنجليزية)

تجد الأوامر والإعدادات وواجهة البرمجة والقائمة الكاملة للقيود في ملف [README](README.md) الإنجليزي.

## الترخيص

يُوزَّع المشروع بموجب [Apache License 2.0](LICENSE).

</div>
