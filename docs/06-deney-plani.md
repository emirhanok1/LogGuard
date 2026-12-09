# Deney planı

**Bu tablo deney planını içerir.** E01 Faz 2'de gerçek HTTP/SQLite ve ayrı tarayıcı akışıyla çalıştırıldı; [sonuç](10-faz2-uygulama-ve-kanit.md). E02 (güvenli silme reddi) ve E10 (erişim-ayrımının dosya-sistemi katmanı) Faz 3'te gerçek loopback HTTP/dosya-sistemi deneyleriyle ölçüldü; [sonuç](11-faz3-uygulama-ve-kanit.md). E03–E09 (collector bütünlük/idempotentlik deneyleri) Faz 4'te sentetik zincirlerle ölçüldü ve hepsi PASS; [sonuç](12-faz4-uygulama-ve-kanit.md). E11 (canlı web → collector alımı ve karşılaştırma) 9 Aralık'ta gerçek loopback HTTP ile ölçüldü, iki varyantta da PASS; [sonuç](12-faz4-uygulama-ve-kanit.md). Nihai karşılaştırma tablosu Faz 5'te birleştirilecek.

| ID | Varyant / aktör | İşlem | Beklenen sonuç | Kontrol türü |
| --- | --- | --- | --- | --- |
| E01 | Güvensiz / user | Bilinen kendi erişim reddi audit kaydını sil | İşlem başarılı, hedef event_id görünümde yok; silme loglanmaz, denetçi görünümünde iz yok | Zafiyet gösterimi — ölçüldü, PASS (9 Aralık güncellemesi) |
| E02 | Güvenli / aynı user | E01 ile aynı istek | 403; hedef kayıt korunur; AUDIT_DELETE_DENIED kabulü doğrulanır | Önleme — **ölçüldü, PASS** |
| E03 | Güvenli / normal kullanım | Login, erişim, logout olayları | Bütünlük doğrulanır; test kümesinde bozulma uyarısı yok | Normal kontrol — ölçüldü, PASS |
| E04 | Deney deposu kopyası / operatör | Bir olay alanını değiştir | HMAC doğrulama hatası | Sonradan tespit — ölçüldü, PASS |
| E05 | Aynı kopya / operatör | Ortadan bir kayıt çıkar | Sıra/zincir eksikliği | Sonradan tespit — ölçüldü, PASS |
| E06 | Aynı kopya / operatör | Checkpoint'in kapsadığı sondaki kaydı çıkar | Checkpoint'in işaret ettiği kayıt yok | Sonradan tespit — ölçüldü, PASS |
| E07 | Aynı kopya / operatör | Eski geçerli zinciri yükle, güncel checkpoint'i koru | Checkpoint uyuşmazlığı | Sonradan tespit — ölçüldü, PASS |
| E08 | Alım / aynı kaynak | Aynı event_id ve içerikle yeniden gönder | Yeni satır yok, aynı alındı cevabı | İdempotent alım — ölçüldü, PASS |
| E09 | Alım / aynı kaynak | Aynı event_id, farklı içerik | Çatışma reddi/uyarısı | Önleme / alım uyarısı — ölçüldü, PASS |
| E10 | Web süreci kimliği | Collector dosyasına doğrudan yazmayı dene | İşletim sistemi erişim reddi | Sistem koruması — **dosya-sistemi katmanı ölçüldü (EACCES, macOS); Windows'ta INCONCLUSIVE; OS-hesabı ayrımı yapılmadı** |
| E11 | Güvensiz ve güvenli / user, collector açık | E01/E02 isteği; ardından `--reconcile` | Güvensizde silinen ACCESS_DENIED `missing_in_app_store` olarak bulunur; güvenlide ret collector'da, karşılaştırma temiz | Sonradan tespit (bağımsız kayıt) — ölçüldü, PASS |
| E12 | Deney kopyası / zincir ve checkpoint'e yazabilen operatör | Son kaydı sil, checkpoint'i yeni son kayda geri al | Tespit edilemez (sınır gösterimi; E06 ile karşılaştır) | Checkpoint ayrımının gerekçesi — ölçüldü, beklendiği gibi |
| E13 | Normal kullanım / user + auditor, collector açık | 20 oturum, 1 collector yeniden başlatması, iki modda | Uyarı yok (yanlış alarm ölçümü) | Normal kontrol — ölçüldü, 2 × 104 olay, 0 FP |

Zaman kalırsa: akış kesintisi (heartbeat tanımlanırsa), eşzamanlı alım, süreç çökmesi, meşru zincir geçişi ve rotasyon. Rotasyon uygulanırsa normal rotasyon testi zorunlu hale gelir. Checkpoint sonrası onaylanmamış kuyruk, bozulma ile aynı şey değildir.

## Deney kaydı şablonu

- Deney ID'si ve git commit'i:
- Başlangıç durumu, kullanılan sentetik veri ve varyant:
- Aktörün sahip olduğu yetkiler:
- Yeniden üretme komutu (uygulama tamamlanınca eklenecek):
- Beklenen sonuç:
- Gerçek HTTP/CLI sonucu:
- Hedef event_id, önce/sonra durumu:
- Kanıt dosyaları:
- Varsa tespit gecikmesi ve ölçüm yöntemi:
- Başarılı / başarısız / sonuçsuz ve gerekçesi:

HTTP 200 tek başına kayıt silindiğinin kanıtı değildir; hedef event_id depoda ve görünümde karşılaştırılır. HTTP 403 tek başına olayın collector'da korunduğunu kanıtlamaz; kabul edilmiş kayıt ayrıca doğrulanır. Eksik bir kimlik veya sıra tek başına kötü niyeti kanıtlamaz.

Sınırlı normal senaryo kümesinde yanlış uyarı sayısı raporlanır. Test sayısı ve koşulları verilmeden genel başarı yüzdesi, saldırgan tespit başarısı veya üretim performansı iddia edilmez.
