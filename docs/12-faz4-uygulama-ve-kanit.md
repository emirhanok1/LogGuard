# Faz 4: bütünlük zinciri, checkpoint ve doğrulayıcı

Durum: **collector zinciri, checkpoint ve doğrulayıcı uygulandı; E03–E09 ölçüldü** (6 Aralık 2026, B). **Canlı web → collector alımı ve karşılaştırma uygulandı; E11 ölçüldü** (9 Aralık 2026, A; bölüm 8). OS-hesabı ayrımı yapılmadı.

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
- A entegrasyonu 9 Aralık'ta tamamlandı (bölüm 8, E11). Sıradaki: **Faz 5** birlikte: E01–E10'u tek karşılaştırma tablosunda topla, normal senaryodaki yanlış alarmı raporla; **Faz 6** rapor + sunum.

## 8. Canlı entegrasyon ve karşılaştırma (A, 9 Aralık)

Faz 2'deki saldırı uygulamanın kendi SQLite deposundan kayıt siler. E04–E07 collector zincirinin kendisine yapılan müdahaleyi yakalar; bu saldırıyı ise ancak web olaylarını oluştuğu anda collector'a göndermek ve iki depoyu karşılaştırmak yakalar.

```mermaid
sequenceDiagram
    actor U as Test kullanıcısı
    participant W as Web uygulaması
    participant D as Uygulama SQLite
    participant C as Collector (ayrı süreç)
    actor A as Denetçi
    U->>W: Korunan rapora erişim denemesi
    W->>D: ACCESS_DENIED yaz
    W->>C: Aynı olay (kaynak token'ı ile)
    C->>C: Doğrula, seq + HMAC zincirine ekle, checkpoint
    U->>W: DELETE /admin/audit-logs/{id} (zafiyetli mod)
    W->>D: Kaydı sil (loglanmaz)
    A->>C: --reconcile uygulama DB'si
    C-->>A: missing_in_app_store: ACCESS_DENIED (seq, aktör, zaman)
```

- **Ayrı süreç:** `python -m logguard.collector` yalnızca `127.0.0.1:5001`'de, tek iş parçacığıyla çalışır (tek yazıcı). HMAC anahtarı, zincir ve checkpoint bu süreçtedir; web süreci bunlara erişmez ([server.py](../src/logguard/collector/server.py)).
- **Kaynak kimliği:** Web, olayı `Authorization: Bearer <token>` ile gönderir. Token `runtime/intake.token` dosyasındadır ve yalnızca kaynağı tanıtır; zincir anahtarı değildir (ADR-002). Yanlış token 401 alır ve zincire hiçbir şey yazılmaz.
- **İletim:** `record_event` olayı önce uygulama deposuna yazar, sonra collector'a gönderir ([audit.py](../src/logguard/audit.py)). Collector kapalıysa uygulama çalışmaya devam eder ve uyarı loglar; o olay yalnızca değiştirilebilir uygulama deposunda kalır (ADR-007, dayanıklı kuyruk yok).
- **Karşılaştırma:** `--reconcile` önce zinciri doğrular, sonra uygulama deposunu salt okunur açar. Collector'da olup uygulamada olmayan olaylar `missing_in_app_store`, uygulamada olup collector'a hiç ulaşmayanlar `not_in_collector` olarak raporlanır ([reconcile.py](../src/logguard/collector/reconcile.py)). Otomatik "saldırgan" hükmü verilmez.

### Ölçülen E11

Komut: `.\.venv\Scripts\python.exe scripts/run_phase4_e11.py`. Web ve collector gerçek loopback HTTP servisleri olarak çalışır; veri sentetik ve tek kullanımlıktır. [result.json](../evidence/phase4-e11/result.json).

| Varyant | Silme isteği | Uygulama deposunda hedef | Collector zinciri | Karşılaştırma | Sonuç |
| --- | --- | --- | --- | --- | --- |
| vulnerable | HTTP 200 | 0 (silindi) | Doğrulandı; LOGIN, ACCESS_DENIED, LOGOUT | `missing_in_app_store`: hedef ACCESS_DENIED | PASS |
| secure | HTTP 403 | 1 (korundu) | Doğrulandı; AUDIT_DELETE_DENIED dahil | Temiz | PASS |

Böylece aynı saldırı için iki savunma katmanı ayrı ayrı gösterilir: güvenli kod silmeyi **önler** (E02); zafiyetli kod çalışsa bile ayrı collector silinen kaydı **tespit eder** (E11).

Testler: [tests/test_integration.py](../tests/test_integration.py) (4 test: zafiyetli silmenin tespiti, güvenli modda temiz karşılaştırma, yanlış token reddi, collector kapalıyken web'in çalışması). Windows'ta `python -m pytest` → 74 passed, 1 failed (bilinen POSIX dosya izni testi).

Sınırlar: tespit, olayın silinmeden önce collector'a ulaşmasına bağlıdır. Tek iş parçacıklı yerel collector, yanıtı kapatmayan bir istemci yüzünden bekleyebilir (laboratuvar sınırı). Web ve collector aynı OS hesabında çalışır.

## 9. Checkpoint ve anahtar ayrımı, E12 (A, 9 Aralık)

İlk uygulamada zincir (`chain.jsonl`), checkpoint ve HMAC anahtarı aynı klasördeydi. Zinciri değiştirebilen biri checkpoint'i de geri alabilir ve anahtarı okuyabilirse ADR-005'in koruması boşa düşer. `Collector`, `verify_chain` ve `reconcile` artık ayrı `checkpoint_dir` ve `key_dir` kabul eder; varsayılan eski davranıştır. Collector CLI ve E11 üçünü ayrı klasöre yazar: `<store>`, `<store>.checkpoint`, `<store>.key`.

E12 bu ayrımın gerekçesini ölçer ([result.json](../evidence/phase4-integrity/result.json)):

| ID | Aktörün yetkisi | İşlem | Ölçülen | Anlamı |
| --- | --- | --- | --- | --- |
| E06 | Yalnızca zincir | Checkpoint'li son kaydı sil | `missing_checkpointed_record` | Tespit edildi |
| E12 | Zincir + aynı yerdeki checkpoint | Son kaydı sil, checkpoint'i yeni son kayda geri al | Anomali yok (`ok: true`) | Tespit edilemez |

E12'de "PASS", beklenen sınırın ölçüldüğü anlamına gelir. Laboratuvarda üç klasör aynı OS hesabındadır; gerçek ayrım için checkpoint ayrı hesap/disk veya salt-ekleme ortamında, anahtar yalnızca collector hesabında tutulmalıdır. Bu bir sistem seviyesi öneridir, bu projede uygulanmış değildir.

Test: `test_checkpoint_and_key_can_live_outside_the_chain_store`. Windows'ta `python -m pytest` → 77 passed (POSIX dosya izni kontrolü artık yalnızca POSIX'te çalışır).
