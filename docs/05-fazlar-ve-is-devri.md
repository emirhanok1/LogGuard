# Fazlar ve iş devri

İsimler henüz alınmadığı için A = bu çalışmayı başlatan kişi; B = arkadaşı. Sırayla devralma esas; istenirse B, Faz 1 sözleşmesine göre bağımsız doğrulayıcı geliştirebilir. Paralel çalışma zorunlu değil.

| Faz | Sorumlu | Bitiş ölçütü | Durum |
| --- | --- | --- | --- |
| 1. Kapsam, kaynaklar ve temel kurulum | A | Belgeler + sözleşme + çalışan iskelet + doğrulama | Hazır; sonuçlar docs/09'da |
| 2. Güvensiz uygulama ve PoC | A | Sentetik olay üretimi ve yetkisiz silme kanıtı | Tamamlandı; sonuçlar docs/10'da |
| 3. Güvenli işlev ve sistem koruması | B | Aynı isteğe ret, kod diff'i, erişim ayrımı kanıtı | Tamamlandı; sonuçlar docs/11'de |
| 4. Bütünlük ve temel anomali | B → A | Zincir/checkpoint doğrulama, entegrasyon | B payı tamamlandı (docs/12); A entegrasyonu kaldı |
| 5. Karşılaştırmalı deney | A + B | Gerçek sonuçlar ve tekrar kurulabilir kanıtlar | Başlamadı |
| 6. Rapor ve sunum | A + B | İster matrisi kapanmış teslim paketi | Başlamadı |

Her fazda rapor notu ve kaynakça güncellenir. Ekran görüntüsü kod çalıştırılırken alınır; sonradan sonuç uydurulmaz. Faz 1 şeması saldırı akış şemasıdır; faz listesi bunun yerine geçmez.

## Faz 2'nin tamamlanan çalışma paketi

1. SQLite kullanıcı/audit tabloları ve sentetik seed verisi.
2. Parola hash'leri, oturum yönetimi, sunucudan yüklenen user/auditor rolleri.
3. Login, logout, korunan örnek kaynak ve audit görünümü.
4. Aynı olay sözleşmesiyle normal olay üretimi.
5. Yalnızca açıkça etkinleştirilen yerel güvensiz laboratuvar varyantında eksik işlem yetkilendirmesi.
6. Seçilen audit kaydı için önce/sonra kanıt; reset aracı sadece proje instance dizinini kapsar.
7. Aynı HTTP isteğinin güvenli varyant testi için saklanması.

Güvenli olmayan varyant varsayılan veya uzaktan erişilebilir çalışma biçimi olmaz. Güvensiz ve güvenli varyantlar ayrı veritabanları kullanır; birinin kanıtı diğerinin durumunu değiştirmez. Cookie tabanlı değişiklik isteklerinde CSRF gibi ilgisiz açıkların deneyi karıştırmaması sağlanır; hedeflenen fark işlem yetkilendirmesidir.

## Devir düzeni

Göreve başlamadan `git status` ve son devir notunu kontrol et; ekipçe commit edilmemiş çalışmanın üstüne yazma. Çalışan sürümü küçük commit'lerle bırak. Dal örnekleri: `phase-2/vulnerable-lab`, `phase-3/secure-audit`. `main` çalışan temeli tutar.

```text
Faz / sorumlu:
Tamamlanan:
Çalıştırma komutu:
Test komutu ve gerçek sonucu:
Bilinen eksik / risk:
Sıradaki somut iş:
Commit:
```

## Faz 1 devri (tarihsel)

- Tamamlanan: kapsam, tehdit modeli, şemalar, kaynakça, rapor/deney planı, Flask iskeleti, sözleşme testleri.
- Gerçek doğrulama sonucu: docs/09-faz1-dogrulama.md.
- O aşamada sıradaki iş: yukarıdaki Faz 2 paketi.
- GitHub: gerçek depo ve aktarım durumu README/teslim mesajında doğrulanır; bağlantı varsayılmaz.
- B'nin GitHub hesabı bilinmiyor; ortak erişim daveti gönderilmedi. Kullanıcı adı geldiğinde ayrıca yapılacak.

## Faz 2 devri

- Tamamlanan: SQLite seed hesapları, hash'li parolalar, sunucudan rol yükleme, oturum/CSRF, korunan rapor, audit görünümü/API, açıkça seçilen güvensiz silme işlevi ve sınırlı reset aracı.
- Kontroller: 47 pytest testi; gerçek loopback HTTP + SQLite E01; ayrı tarayıcı giriş → 403 → silme → görünüm → çıkış akışı. Sonuçlar docs/10 ve evidence altında.
- Çalıştırma: `python -m logguard --vulnerable` (proje sanal ortamında).
- Tekrarlama: `python scripts/run_phase2_e01.py`; yalnızca kendi yerel sunucusunu/verisini kullanır.
- Bilinen sınır: baseline modu yalnızca silme deneyini kapatır, nihai güvenli sürüm değildir. Collector/HMAC/checkpoint yok; silme isteği ve sonucu iz bırakır.
- Sıradaki somut iş **Faz 3**: `web.delete_audit_log` işlevini aynı istek üzerinde sunucu tarafı işlem yetkilendirmesiyle düzelt; ret olayını doğrula; ayrı depo/collector güven alanını kur ve izin deneyini yap. Auditor okuma rolü olarak kalır. Kaynak şemasına uygulamadan `seq`/`tag` ekleme.
- HTTP karşılaştırma isteği: `evidence/phase2-request-template.json`; gerçek cookie ve CSRF değeri yeniden girişten alınır, Git'e yazılmaz.

## Faz 3 devri

- Faz / sorumlu: Faz 3 / B.
- Tamamlanan: `secure` modu (üçüncü mod, ayrı DB ve çerez); `web.delete_audit_log` içinde sunucu tarafı işlem yetkilendirmesi (`audit_deletion_authorized`); güvenli modda silme isteği 403 + `AUDIT_DELETE_DENIED` ve hedef kayıt korunur; denetçi salt-okunur; `--secure` CLI bayrağı; sağlık ucu güvenli modda phase 3; erişim-ayrımının dosya-sistemi katmanı (E10-light) ve web config'de collector anahtarı olmadığının kanıtı; collector güven-alanı iskeleti.
- Çalıştırma: `python -m logguard --secure` (proje sanal ortamında).
- Test komutu ve gerçek sonucu: `python -m pytest` → **58 passed** (47 eski + 11 yeni, `tests/test_secure.py`). Faz 2 vulnerable davranışı değişmedi; baseline hâlâ silme açmaz.
- Tekrarlama: `python scripts/run_phase3_e02.py` (E02, güvenli silme reddi) ve `python scripts/run_phase3_e10.py` (E10-light, izin reddi); ikisi de ölçüldü, sonuçlar `evidence/phase3-e02/` ve `evidence/phase3-e10/`, özet docs/11.
- Bilinen sınır / risk: E10 tek kullanıcılı makinede dosya izinleriyle sınırlıdır; tam OS-hesabı/konteyner ayrımı, checkpoint yazıcısı ayrımı ve HMAC zinciri yapılmadı. Güvenli sürüm web katmanı önlemesidir; bütünlük/sonradan tespit garantisi vermez.
- Sıradaki somut iş **Faz 4** (arkadaşın): collector, HMAC zinciri, checkpoint ve doğrulayıcı (ADR-003/004/005); E04–E09; OS-hesabı ayrımını E10'un üstüne koy. Entegrasyon B'de.
- Commit: `phase-3/secure-audit` dalı; `main`'e birleştirme ekip kararı.

## Faz 4 devri (B payı)

- Faz / sorumlu: Faz 4 / B kurar, A entegre eder.
- Tamamlanan (B): `src/logguard/collector/` — HMAC-SHA256 zarf zinciri (ADR-003/004), tek yazıcı + sıra atama + idempotent alım, ayrı checkpoint (ADR-005) ve açıklanabilir anomali doğrulayıcısı (ADR-006); anahtar collector güven alanında (web config'de yok). Zarf sözleşmesi `contracts/envelope-v1.schema.json`.
- Test komutu ve gerçek sonucu: `python -m pytest` → **71 passed** (13 yeni `tests/test_collector.py`). Faz 2/3 davranışı değişmedi.
- Tekrarlama: `python scripts/run_phase4_integrity.py` → E03–E09 hepsi PASS; sonuç `evidence/phase4-integrity/result.json`, özet docs/12.
- Bilinen sınır / risk: canlı web → collector alımı yapılmadı (A'nın entegrasyonu); OS-hesabı/konteyner ayrımı yapılmadı (dosya-sistemi katmanı Faz 3'te); anahtar+checkpoint birlikte ele geçirilirse yeniden yazım saptanamaz.
- Sıradaki somut iş: **A entegrasyonu** (web olay akışını collector'a bağla, anahtarı web'e verme), ardından **Faz 5** birlikte (E01–E10 karşılaştırma tablosu, yanlış alarm raporu) ve **Faz 6** (rapor + sunum).
- Commit: aynı çalışma dalı; `main`'e birleştirme ekip kararı.
