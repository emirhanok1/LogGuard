# Collector güven alanı (iskelet — Faz 4)

Bu dizin, ADR-002'deki ayrı collector güven alanının **yer tutucusudur**. Faz 3'te yalnızca
sınır ve erişim-ayrımının dosya-sistemi katmanı kanıtlandı; collector kodu, HMAC zinciri,
checkpoint servisi ve doğrulayıcı **henüz yoktur** (Faz 4).

## Sınırlar (ADR-002 / ADR-003 / ADR-004)

- Web uygulaması bu depoya ve HMAC zincir anahtarına erişmez. Kaynak kimliği zincir anahtarı değildir.
- Zincir anahtarı collector güven alanındadır; web yapılandırmasında bulunmaz. Bunu doğrulayan
  izin deneyi: [scripts/run_phase3_e10.py](../scripts/run_phase3_e10.py), kanıt
  [evidence/phase3-e10/result.json](../evidence/phase3-e10/result.json).
- Çalışma zamanı zincir deposu (`*.jsonl`), anahtarlar ve checkpoint dosyaları **sürüm kontrolüne
  alınmaz**; `.gitignore` ve `runtime/` altında tutulur. Bu dizinde yalnızca bu belge bulunur.

## Faz 4'te eklenecek

Kimliği doğrulanmış yerel alım, tek yazıcı sıralama, `{chain_id, key_id, seq, received_at,
event, prev_tag, tag}` zarfı, HMAC-SHA256 etiketleme, ayrı checkpoint ve doğrulayıcı; E04–E10
bütünlük deneyleri. Bu belge, "collector uygulandı" demeden önce güncellenmez.
