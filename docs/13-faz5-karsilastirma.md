# Faz 5: karşılaştırmalı deney sonuçları

Durum: **E01–E13 ölçüldü ve tek tabloda birleştirildi**. Tarih: 9 Aralık 2026. Ortam: Windows 10, Python 3.11.9, Flask 3.1.3, Werkzeug 3.1.9, jsonschema 4.26.0, pytest 9.2.0. İstisna: E10 macOS'ta (Python 3.12.10, 6 Aralık) ölçüldü; Windows'ta POSIX izinleri anlamlı olmadığı için yeniden çalıştırılmadı. Her kanıt dosyası ölçüm zamanını ve kaynak kodun SHA-256 parmak izini içerir.

Bütün sonuçlar sentetik veriyle, yalnızca yerel laboratuvarda ölçüldü. Genel tespit oranı veya üretim performansı iddia edilmez.

## 1. Ana akış: güvensiz uygulama → saldırı → güvenli uygulama

Ders isterindeki sıra. Aynı aktör (`lab_user`, rol user), aynı hedef (kendi `ACCESS_DENIED` kaydı) ve aynı HTTP isteği (`DELETE /admin/audit-logs/<id>`).

| Adım | Deney | Ne yapıldı | Ölçülen sonuç | Kanıt |
| --- | --- | --- | --- | --- |
| 1. Güvensiz uygulama + saldırı | E01 | Kullanıcı reddedilen erişim denemesinin kaydını siler | HTTP 200; veritabanında hedef 1 → 0; kullanıcının görünümü 2 → 1 kayıt; **denetçinin görünümünde ne hedef ne silme izi var**, yalnızca normal giriş/çıkış; uygulama dışında kalan tek iz web sunucusu erişim günlüğündeki DELETE satırı | [phase2-e01](../evidence/phase2-e01/) |
| 2. Güvenli uygulama (önleme) | E02 | Aynı istek, güvenli sürüm | HTTP 403 `audit_delete_denied`; hedef 1 → 1 korundu; `AUDIT_DELETE_DENIED` kaydı yazıldı | [phase3-e02](../evidence/phase3-e02/) |
| 3a. Sistem seviyesi (tespit) | E11 vulnerable | E01, collector açıkken | Silme yine başarılı (200, hedef 0), ama collector zinciri doğrulandı ve karşılaştırma silinen `ACCESS_DENIED` kaydını `missing_in_app_store` olarak gösterdi | [phase4-e11](../evidence/phase4-e11/) |
| 3b. Sistem seviyesi (iki katman) | E11 secure | E02, collector açıkken | 403; ret kaydı collector'a ulaştı; karşılaştırma temiz | [phase4-e11](../evidence/phase4-e11/) |

Sonuç: güvenli kod saldırıyı **önler** (E02). Uygulama kodu zafiyetli kalsa bile, ayrı collector silinen kaydı sonradan **tespit eder** (E11). İki katman birbirinden bağımsızdır (derinlemesine savunma).

## 2. Collector ve sistem seviyesi deneyler

| ID | Aktör / yetki | İşlem | Beklenen | Ölçülen | Sonuç |
| --- | --- | --- | --- | --- | --- |
| E03 | Normal kullanım | Giriş, erişim, çıkış olayları | Uyarı yok | Uyarı yok | PASS |
| E04 | Zincir kopyasına yazabilen operatör | Bir olay alanını değiştir | `hmac_mismatch` | `hmac_mismatch` | PASS |
| E05 | Aynı | Ortadan bir kayıt sil | `sequence_gap` | `sequence_gap`, `prev_tag_mismatch` | PASS |
| E06 | Aynı (checkpoint'e erişimi yok) | Son kaydı sil | `missing_checkpointed_record` | `missing_checkpointed_record` | PASS |
| E07 | Aynı | Başka bir geçerli zinciri koy | `checkpoint_chain_mismatch` | `checkpoint_chain_mismatch`, `checkpoint_tag_mismatch` | PASS |
| E08 | Kaynak | Aynı olayı tekrar gönder | Yeni satır yok | `duplicate`, 1 satır | PASS |
| E09 | Kaynak | Aynı kimlik, farklı içerik | Çatışma reddi | `IntakeConflict`, 1 satır | PASS |
| E10 | Web süreci kimliği | Kilitli collector deposuna yaz | Erişim reddi | `EACCES` (macOS) | PASS |
| E12 | Zincire **ve aynı yerdeki checkpoint'e** yazabilen operatör | Son kaydı sil, checkpoint'i geri al | Tespit edilemez (sınır) | Uyarı yok | Beklendiği gibi |
| E13 | Normal kullanım, collector açık | 20 oturum + 1 collector yeniden başlatması, iki modda | Uyarı yok | 2 × 104 olay, 0 uyarı | PASS |

## 3. Doğru ve yanlış alarm özeti

Terimler: **TP** (true positive), gerçek müdahalenin uyarı üretmesi. **FN** (false negative), gerçek müdahalenin kaçırılması. **FP** (false positive), müdahale yokken uyarı üretilmesi.

| Durum | Deneyler | Sonuç |
| --- | --- | --- |
| Müdahale var, tespit edildi (TP) | E04, E05, E06, E07, E11 vulnerable | 5 / 5 |
| Müdahale var, alımda engellendi | E09 | Çatışma olarak reddedildi, zincire yazılmadı |
| Müdahale var, kaçırıldı (FN) | E01 (collector yokken uygulama kendi silmesini görmez); E12 (checkpoint aynı yerde) | İkisi de modelin bilinen sınırı: E01 zafiyetin kendisi, E12 checkpoint ayrımının gerekçesi |
| Müdahale yok, uyarı yok (TN) | E03, E08 (tekrar gönderim saldırı sayılmaz), E11 secure, E13 | 0 FP (E13: 208 olay, bir collector yeniden başlatması) |

Bu sayılar küçük bir sentetik küme içindir. Normal kullanımda arşivleme/saklama süresi dolan kayıtların silinmesi olsaydı, bu da `missing_in_app_store` olarak görünürdü. Gerçek bir sistemde bu tür silmeler collector'a ayrıca bildirilmeli, aksi halde FP üretir.

## 4. Önleme, tespit ve kör noktalar

- **Önleme (Faz 3):** sunucu tarafı işlem yetkilendirmesi. Hiçbir uygulama rolü audit kaydı silemez; ret ayrıca kaydedilir. Arayüzde düğmeyi gizlemek önlem sayılmaz; kontrol sunucudadır.
- **Tespit (Faz 4):** olay oluştuğu anda ayrı süreçteki collector'a gider. HMAC zinciri ve checkpoint, zincirdeki değişikliği/silmeyi; karşılaştırma ise uygulama deposundan yapılan silmeyi gösterir.
- **Kör noktalar:**
  - Olay collector'a ulaşmadan silinirse ya da collector kapalıysa tespit olmaz (`not_in_collector` yalnızca uygulamada olup collector'da olmayan kayıtları listeler).
  - Zinciri ve checkpoint'i birlikte değiştirebilen aktör (E12) ya da HMAC anahtarını ele geçiren aktör geçerli bir zincir üretebilir.
  - Bu laboratuvarda web ve collector aynı OS hesabında çalışır (E10 yalnızca dosya izni katmanıdır).

Bu kör noktalar, raporda "sistem seviyesinde alınması gereken önlemler" bölümünün gerekçesidir: ayrı servis hesabı, checkpoint'in ayrı ve salt-ekleme ortamda tutulması, anahtarın yalnızca collector'da kalması, collector kesintisinin izlenmesi.

## 5. Tekrar üretme

Repo kökünden, proje sanal ortamında:

```powershell
.\.venv\Scripts\python.exe -m pytest                         # 79 test
.\.venv\Scripts\python.exe scripts/run_phase2_e01.py          # E01
.\.venv\Scripts\python.exe scripts/run_phase3_e02.py          # E02
.\.venv\Scripts\python.exe scripts/run_phase3_e10.py          # E10 (yalnızca POSIX'te anlamlı)
.\.venv\Scripts\python.exe scripts/run_phase4_integrity.py    # E03–E09, E12
.\.venv\Scripts\python.exe scripts/run_phase4_e11.py          # E11
.\.venv\Scripts\python.exe scripts/run_phase5_e13.py          # E13
```

Betikler yalnızca kendi başlattıkları loopback servislerini ve `runtime/` ya da `instance/` altındaki tek kullanımlık veriyi kullanır. Her çalıştırma ilgili `evidence/` dosyasını yeni ölçümle değiştirir.

## 6. İster matrisi etkisi

- **R06** (güvensiz → güvenli, aynı işlem): bölüm 1 ile kapandı.
- **R09** (terminoloji ve yönetim analizi): TP/FP/FN, önleme/tespit ayrımı ve kör noktalar ölçümle verildi. Olay müdahalesi ("nasıl yönetilmeli") Faz 6 raporunda yazılacak.
- **R07** (ekranlar): tarayıcı ekranları güncel sürümle yeniden çekilecek (güvensiz silme, denetçi görünümü, güvenli modda ret). Terminal çıktıları için `--reconcile` ekranı da alınacak.
