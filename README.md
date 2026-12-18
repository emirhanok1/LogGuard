# LogGuard

**MITRE ATT&CK T1070 Kapsamında Web Uygulamalarında Log Bütünlüğü ve Anomali Tespit Sistemi**

İki kişilik Web Uygulama Güvenliği dersi projesi. Teslim hedefi: **18 Aralık 2026** (kullanıcının bildirdiği güncel tarih; önce 14 Aralık'tı).

GitHub: [emirhanok1/LogGuard](https://github.com/emirhanok1/LogGuard) — özel depo.

## Mevcut durum

**Faz 5: karşılaştırmalı deney tamamlandı (9 Aralık).** E01–E13 tek tabloda: güvensiz sürümde kayıt iz bırakmadan silinir (E01), güvenli sürüm aynı isteği reddeder (E02), collector silinen kaydı yine de bulur (E11); normal kullanımda 208 olayda 0 yanlış alarm (E13). Ayrıntı: [docs/13](docs/13-faz5-karsilastirma.md). **Faz 6 (18 Aralık):** rapor (`teslim/LogGuard_Rapor.docx` ve `.pdf`) ve sunum (`teslim/LogGuard_Sunum.pptx`, konuşma notları slayt notlarında) hazır.

**Faz 4: collector bütünlük zinciri ve doğrulayıcı tamamlandı (B payı).** HMAC-SHA256 zarf zinciri, tek yazıcı + sıra atama + idempotent alım, ayrı checkpoint ve açıklanabilir anomali doğrulayıcısı uygulandı; E03–E09 sentetik zincirlerle ölçüldü ve hepsi PASS (docs/12). Zincir anahtarı collector güven alanındadır, web config'de yoktur. Canlı web → collector alımı (A) 9 Aralık'ta eklendi: web olayları ayrı collector sürecine kaynak token'ıyla iletir, karşılaştırma (`--reconcile`) uygulamadan silinen kaydı collector'dan kanıtlar (E11, PASS). OS-hesabı ayrımı yapılmadı; genel tespit oranı iddiası yok.

**Faz 3: güvenli sürüm ve sistem korumasının dosya-sistemi katmanı tamamlandı.** Faz 2'de normal kullanıcının seçilen sentetik audit kaydını silebildiği gerçek HTTP ve tarayıcı deneyleriyle gösterilmişti. Faz 3'te aynı işlev `secure` modda sunucu tarafı işlem yetkilendirmesiyle düzeltildi: aynı istek 403 `audit_delete_denied` alır, hedef kayıt korunur ve `AUDIT_DELETE_DENIED` olayı yazılır (E02, ölçüldü). Erişim ayrımının dosya-sistemi katmanı ölçüldü: web kimliği kilitli collector deposuna yazamaz ve web config'de collector anahtarı yoktur (E10-light). Collector, HMAC zinciri ve kriptografik doğrulayıcı Faz 4'te eklendi (yukarıda).

Amaç: uygulama denetim kayıtlarının eksik yetkilendirme nedeniyle silinmesini kontrollü laboratuvarda göstermek; aynı işlevi düzeltmek ve kabul edilmiş kayıtların sonradan değiştirilmesini/silinmesini saptayan bir mekanizma geliştirmek.

## Hızlı başlangıç (PowerShell, Python 3.11+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m logguard
```

Sunucu yalnızca `http://127.0.0.1:5000/` üzerinde çalışır. `/health` JSON durumunu verir; `/` yerel laboratuvarı gösterir. Hata ayıklama modu kapalıdır. Sanal ortamı etkinleştirmek veya PowerShell yürütme politikasını değiştirmek gerekmez. Varsayılan `baseline` modunda silme deneyi kapalıdır; bu mod Faz 3'ün tamamlanmış güvenli sürümü değildir.

`requirements-lock.txt` doğrulanan Python 3.11 / Windows paket sürümlerini sabitler; `pyproject.toml` geliştirme için izin verilen aralıkları tanımlar. Bu liste hash kilidi değildir. Farklı Python sürümlerinde uyumluluk ayrıca kontrol edilir.

## Faz 2 laboratuvarı

```powershell
# Güvensiz işlev yalnızca açıkça seçilir; sabit loopback adresine bağlanır.
.\.venv\Scripts\python.exe -m logguard --vulnerable

# Tekrarlanabilir HTTP + veritabanı deneyi (sunucu başlatıp kendisi kapatır).
.\.venv\Scripts\python.exe scripts/run_phase2_e01.py
```

| Sentetik hesap | Laboratuvar parolası | Rol |
| --- | --- | --- |
| `lab_user` | `Lab-User-2026!` | user; korunan rapora erişemez |
| `lab_auditor` | `Lab-Auditor-2026!` | auditor; tüm sentetik audit kayıtlarını okuyabilir |

Bu parolalar yalnızca projedeki açıkça tanımlı örnek hesaplarındır. Gerçek hesaplarda kullanılmaz; veritabanında hash olarak tutulur. Yerel oturum anahtarı otomatik üretilir ve Git'e alınmaz.

Manuel deney: `lab_user` ile giriş yap → “Korunan rapor” bağlantısını aç → 403 sonrası “Denetim kayıtlarını incele” → `ACCESS_DENIED` kaydının event_id değerini not et → yalnızca o test kaydını sil → yenile ve aynı event_id'nin yokluğunu karşılaştır → çıkış yapıp `lab_auditor` ile gir ve denetçi görünümünde hedefin ve silme izinin olmadığını gör. Silme işlemi uygulama audit'ine yazılmaz (CWE-778); yalnızca sunucu konsolundaki HTTP erişim satırı kalır, tam görünmezlik iddia edilmez.

Sıfırlama için sunucuyu durdurup aşağıdaki komutu çalıştırın, ardından yeniden başlatın:

```powershell
.\.venv\Scripts\python.exe -m logguard --vulnerable --reset-lab --confirm-lab-reset
```

Reset sadece seçilen modun, sahiplik işaretli sentetik SQLite tablolarını temizler; diğer mod ve dosyalara dokunmaz. Eski oturumlar geçersizleşir. `--vulnerable` olmadan reset `baseline` verisini hedefler. Oturum çerezi yerel HTTP nedeniyle Secure değildir; ortamın üretim güvenliği iddiası yoktur.

## Faz 3 laboratuvarı

```powershell
# Güvenli sürüm: aynı silme isteği yetkilendirmeyle reddedilir ve kaydedilir.
.\.venv\Scripts\python.exe -m logguard --secure

# E02: aynı istek güvenli moda; 403 + korunan kayıt + AUDIT_DELETE_DENIED.
.\.venv\Scripts\python.exe scripts/run_phase3_e02.py

# E10-light: web kimliğinin kilitli collector deposuna yazamadığı izin deneyi.
.\.venv\Scripts\python.exe scripts/run_phase3_e10.py
```

Güvenli modda hiçbir uygulama rolü audit kaydı silemez: normal kullanıcı reddedilir, denetçi salt-okunur kalır. Üç mod (`baseline`, `vulnerable`, `secure`) ayrı veritabanı ve ayrı çerez kullanır; birinin kanıtı diğerini değiştirmez. Güven-alanı sınırı: [collector/README.md](collector/README.md).

## Faz 4 collector (bütünlük)

```powershell
# E03-E09: HMAC zinciri, checkpoint ve dogrulayici anomali tespitleri (sentetik zincirler).
.\.venv\Scripts\python.exe scripts/run_phase4_integrity.py
```

Canlı entegrasyon (komutlar repo kökünden; her laboratuvar modu için ayrı collector deposu):

```powershell
# 1. terminal: collector; HMAC anahtarı ve zincir yalnızca bu süreçte
.\.venv\Scripts\python.exe -m logguard.collector --store runtime/collector-vulnerable

# 2. terminal: web, her olayı collector'a iletir; başlangıçta veritabanı yolunu yazar
.\.venv\Scripts\python.exe -m logguard --vulnerable --collector

# Saldırıdan sonra: zinciri doğrula ve uygulama veritabanıyla karşılaştır
.\.venv\Scripts\python.exe -m logguard.collector --store runtime/collector-vulnerable --reconcile <web'in yazdığı veritabanı yolu>

# E11: aynı akışın iki modda tekrarlanabilir ölçümü
.\.venv\Scripts\python.exe scripts/run_phase4_e11.py
```

Collector zinciri `--store` klasörüne, checkpoint'i `<store>.checkpoint`, HMAC anahtarını `<store>.key` klasörüne yazar; zinciri değiştirebilen biri checkpoint'i de geri alabilirse silme fark edilmez (E12). `--reset-lab` sonrası uygulama veritabanı boşalır; eski collector deposuyla karşılaştırma bütün eski olayları "eksik" gösterir. Sıfırlamadan sonra yeni bir `--store` kullanın.

Collector ayrı güven alanıdır: HMAC zincir anahtarı yalnızca collector'da tutulur, web config'de yoktur (Faz 3 E10-light bunu ölçer). Kod [src/logguard/collector/](src/logguard/collector/), zarf sözleşmesi [contracts/envelope-v1.schema.json](contracts/envelope-v1.schema.json). Çalışma-zamanı deposu, checkpoint ve anahtar Git'e alınmaz.

## Belgeler

| Belge | İçerik |
| --- | --- |
| [Kapsam ve isterler](docs/01-kapsam-ve-isterler.md) | İster–faz–kanıt eşleştirmesi, kapsam sınırı |
| [Tehdit modeli ve akışlar](docs/02-tehdit-modeli.md) | Web bağlantısı, T1070 gerekçesi, saldırı ve savunma şeması |
| [Mimari kararlar](docs/03-mimari-kararlar.md) | Güven alanları, HMAC ve checkpoint sözleşmesi |
| [Ortak olay sözleşmesi](docs/04-olay-sozlesmesi.md) | Alanlar, kanonik kodlama ve aktarım sınırı |
| [Fazlar ve iş devri](docs/05-fazlar-ve-is-devri.md) | Sorumlular, bitiş ölçütleri ve devir kaydı |
| [Deney planı](docs/06-deney-plani.md) | E01–E12 deneyleri, beklenen sonuçlar ve durumları |
| [Kaynakça](docs/07-kaynakca.md) | Birincil kaynaklar, sürüm/taslak ayrımı |
| [Rapor iskeleti](docs/08-rapor-iskeleti.md) | Rapor ve sunum için kanıt yerleri |
| [Faz 1 doğrulama](docs/09-faz1-dogrulama.md) | Gerçek kontroller ve kalan işler |
| [Faz 2 uygulama ve kanıt](docs/10-faz2-uygulama-ve-kanit.md) | Zafiyet açıklaması, gerçek sonuçlar, ekranlar ve Faz 3 devri |
| [Faz 3 uygulama ve kanıt](docs/11-faz3-uygulama-ve-kanit.md) | Güvenli sürüm, kod diff'i, E02/E10 ölçümleri ve Faz 4 devri |
| [Faz 4 uygulama ve kanıt](docs/12-faz4-uygulama-ve-kanit.md) | Collector HMAC zinciri, checkpoint, doğrulayıcı, canlı entegrasyon; E03–E09, E11, E12 |
| [Faz 5 karşılaştırma](docs/13-faz5-karsilastirma.md) | E01–E13 tek tablo, TP/FP/FN özeti, önleme/tespit, tekrar üretme komutları |

## Dizinler

```text
src/logguard/       # Yerel web laboratuvarı, audit üreticisi ve olay sözleşmesi
src/logguard/collector/  # Faz 4 collector: HMAC zinciri, checkpoint ve doğrulayıcı
contracts/         # JSON Schema (olay ve zarf sözleşmeleri)
examples/          # Sentetik, açıkça etiketlenmiş örnekler
tests/             # Sözleşme, laboratuvar, güvenli mod, collector ve entegrasyon testleri
docs/              # Tasarım, rapor ve devir belgeleri
evidence/          # E01–E12 ölçüm çıktıları ve tarayıcı ekranları
scripts/           # Sadece yerel hedef kullanan tekrarlanabilir deneyler
```

## Ortak çalışma

Çalışma doğrudan `main` üzerinde yapılır; ayrı dal açılmaz. Başlamadan `git pull`, açıklayıcı commit'ler kullanın. Göreve başlamadan `docs/05-fazlar-ve-is-devri.md` dosyasını okuyun; bitirince test sonuçlarını ve sıradaki işi yazın.
Bu eğitim laboratuvarı gerçek kullanıcı verileri, kurum sistemleri veya üretim ortamları için hazırlanmış bir ürün değildir. Anahtarlar, yerel veritabanları ve ham çalışma kayıtları sürüm kontrolüne alınmaz. Lisans seçimi ekip kararı olarak açık bırakıldı.
