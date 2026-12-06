# Faz 4: bütünlük zinciri, checkpoint ve doğrulayıcı

Durum: **collector zinciri, checkpoint ve doğrulayıcı uygulandı; E03–E09 ölçüldü**. Tarih: 6 Aralık 2026. Canlı web → collector alım entegrasyonu (A'nın payı) ve OS-hesabı ayrımı bu belgede gösterilmez.

## 1. Kapsam ve sınır

Bu faz, kabul edilmiş kayıtların **sonradan değiştirilmesini/silinmesini** saptayan kriptografik mekanizmayı kurar. Collector ayrı bir güven alanıdır (ADR-002): HMAC zincir anahtarı yalnızca collector'dadır, web yapılandırmasında bulunmaz (Faz 3 E10-light bunu ölçtü). Web uygulamasının `record_event` çıktısını collector'a **canlı** bağlayan entegrasyon adımı A'ya aittir; burada collector sentetik olaylarla, yerel ve tek kullanımlık depolarla doğrulanır.

Kod: [src/logguard/collector/](../src/logguard/collector/) — `envelope.py` (kanonik bayt + HMAC), `store.py` (tek yazıcı, sıra atama, idempotent alım, checkpoint), `verify.py` (anomali sınıfları), `keys.py` (collector güven alanındaki anahtar). Zarf sözleşmesi: [contracts/envelope-v1.schema.json](../contracts/envelope-v1.schema.json).

## 2. Zarf ve zincir (ADR-003/004)

Zarf: `{chain_id, key_id, seq, received_at, event, prev_tag, tag}`. Kurallar:

- `seq` 1'den başlar, birer artar; zincir başında `prev_tag` 64 sıfırdır; `chain_id` her zincirde benzersizdir.
- `tag` = HMAC-SHA256, **`tag` hariç** tüm zarfın kararlı JSON baytları üzerinde. `prev_tag` önceki kaydın etiketidir.
- Kanonik kodlama: UTF-8, sıralı anahtarlar, boşluksuz ayırıcı, NaN yok; dosyada tek `LF` kayıt ayırıcısı HMAC'in parçası değildir.
- Kaynak olay paylaşılan v1 sözleşmesiyle doğrulanır; uygulamanın gönderdiği `seq`/`tag` gibi collector alanları bu doğrulamada **reddedilir** (ADR-003). Karşılaştırmalar sabit sürelidir.

Tek yazıcı sırası (ADR-005): kayıt dayanıklı yazılır (`flush`+`fsync`), checkpoint ayrı ve atomik güncellenir (`os.replace`), sonra alındı cevabı döner. Dosyalar arası atomiklik varsayılmaz.

İdempotent alım (ADR-003): aynı `event_id` + aynı içerik → yeni satır yazılmadan önceki alındı döner (`duplicate`); aynı `event_id` + farklı içerik → `IntakeConflict`.

## 3. Checkpoint ve doğrulama (ADR-005/006)

Checkpoint `{chain_id, seq, tag}`; log'dan ayrı, en son güvenilir referans. Doğrulayıcı açıklanabilir anomali sınıfları üretir; her uyarı etkilenen kaydı ve sebebini söyler, otomatik "saldırgan" hükmü vermez:

`hmac_mismatch`, `sequence_gap`, `prev_tag_mismatch`, `missing_checkpointed_record`, `checkpoint_chain_mismatch`, `checkpoint_tag_mismatch`, `missing_checkpoint`, `truncated_record`. `log_last_seq > checkpoint_seq` tek başına anomali değildir; referansa henüz bağlanmamış kuyruk (`unreferenced_tail`) olarak bilgilendirilir. Yarım/bozuk son JSON satırı sessizce düzeltilmez; doğrulama durdurulur (`halted`).

## 4. Ölçülen E03–E09

Komut (proje sanal ortamında):

```bash
.venv/bin/python scripts/run_phase4_integrity.py
```

Betik `runtime/` altında tek kullanımlık sentetik zincirler kurar, sabit test anahtarı kullanır ve iş sonunda depoları siler. [result.json](../evidence/phase4-integrity/result.json).

| ID | İşlem | Beklenen | Ölçülen anomali sınıf(lar)ı | Sonuç |
| --- | --- | --- | --- | --- |
| E03 | Normal login/erişim/logout | Uyarı yok | (yok) | PASS |
| E04 | Bir olay alanını değiştir | `hmac_mismatch` | `hmac_mismatch` | PASS |
| E05 | Ortadan bir kayıt çıkar | `sequence_gap` | `sequence_gap`, `prev_tag_mismatch` | PASS |
| E06 | Checkpoint'li son kaydı çıkar | `missing_checkpointed_record` | `missing_checkpointed_record` | PASS |
| E07 | Başka geçerli zinciri yükle, checkpoint'i koru | `checkpoint_chain_mismatch` | `checkpoint_chain_mismatch`, `checkpoint_tag_mismatch` | PASS |
| E08 | Aynı id + içerik yeniden gönder | Yeni satır yok | `duplicate`, satır sayısı 1 | PASS |
| E09 | Aynı id, farklı içerik | Çatışma | `IntakeConflict`, satır sayısı 1 | PASS |

E05 ve E07'de birden çok sınıf birlikte tetiklenir; bu beklenen davranıştır (bir kayıt silindiğinde hem sıra hem prev_tag kopar). Testler: [tests/test_collector.py](../tests/test_collector.py).

## 5. Testler

```
.venv/bin/python -m pytest
71 passed
```

Yeni 13 test (test_collector.py): zincir kurulumu/sıra/prev_tag/etiket; idempotentlik; çatışma; collector alanlarının reddi; anahtarın özel yazılması ve web'den istenmemesi; yeniden başlamada durum; E04–E07 tespitleri; bozuk satırda durdurma; referanssız kuyruğun anomali olmaması. Faz 2/3 davranışı değişmedi.

## 6. Güven varsayımları ve sınırlar

- Anahtar ve checkpoint collector güven alanındadır. İkisini birden ele geçiren aktör, geçerli bir zinciri yeniden yazabilir; bu durum açıkça raporlanır (ADR-004).
- Collector'a ulaşmadan kaybolan/yanlış üretilen olaylar bu güvenceye dahil değildir (ADR-007). HMAC burada depolama bütünlüğü içindir, aktarım kimlik doğrulaması değildir.
- Sentetik laboratuvar ve sabit test anahtarıyla ölçüm; üretim performansı veya genel tespit oranı iddia edilmez.

## 7. İster matrisi ve devir

- **R05** (sistem seviyesi önlem): bütünlük/sonradan tespit katmanı uygulandı; dosya-sistemi erişim ayrımıyla (Faz 3 E10-light) birlikte. OS-hesabı/konteyner ayrımı hâlâ ortam kararı.
- Sıradaki iş (A — entegrasyon): web `record_event` akışını collector'a kimliği doğrulanmış yerel alımla bağla; anahtar web'e verilmez. Sonra **Faz 5** birlikte: E01–E10'u tek karşılaştırma tablosunda topla, normal senaryodaki yanlış alarmı raporla; **Faz 6** rapor + sunum.
