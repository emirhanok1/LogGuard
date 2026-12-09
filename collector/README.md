# Collector güven alanı

Collector, ADR-002'deki ayrı güven alanıdır. **Faz 4'te uygulandı**: HMAC-SHA256 zarf zinciri,
tek yazıcı + sıra atama + idempotent alım, ayrı checkpoint ve açıklanabilir anomali doğrulayıcısı.
Kod `src/logguard/collector/` altındadır; bu dizin yalnızca bu belgeyi ve çalışma-zamanı deposunu
(gitignore'lu) barındırır.

## Sınırlar (ADR-002 / ADR-003 / ADR-004)

- Web uygulaması bu güven alanına ve HMAC zincir anahtarına erişmez. Kaynak kimliği zincir anahtarı değildir.
- Zincir anahtarı collector güven alanındadır; web yapılandırmasında bulunmaz. Doğrulayan izin deneyi:
  [scripts/run_phase3_e10.py](../scripts/run_phase3_e10.py), kanıt
  [evidence/phase3-e10/result.json](../evidence/phase3-e10/result.json).
- Çalışma zamanı zincir deposu (`chain.jsonl`), checkpoint (`checkpoint.json`) ve anahtar
  (`collector.key`) **sürüm kontrolüne alınmaz**; `.gitignore` ve `runtime/` altında tutulur.

## Uygulama ve kanıt

- Kod: [src/logguard/collector/](../src/logguard/collector/) — `envelope.py`, `store.py`, `verify.py`, `keys.py`.
- Sözleşme: [contracts/envelope-v1.schema.json](../contracts/envelope-v1.schema.json).
- Deney: `python scripts/run_phase4_integrity.py` (E03–E09); belge [docs/12](../docs/12-faz4-uygulama-ve-kanit.md).

## Canlı alım (A — 9 Aralık'ta uygulandı)

`python -m logguard.collector` collector'ı ayrı süreç olarak `127.0.0.1:5001`'de başlatır; web
`--collector` ile her olayı kaynak token'ıyla (`runtime/intake.token`, zincir anahtarı değil) iletir.
`--reconcile <uygulama DB>` zinciri doğrular ve uygulamadan silinmiş olayları raporlar. Ölçüm: E11,
[docs/12 bölüm 8](../docs/12-faz4-uygulama-ve-kanit.md). OS-hesabı/konteyner ayrımı yapılmadı.
