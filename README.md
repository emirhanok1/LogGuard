# LogGuard

**MITRE ATT&CK T1070 Kapsamında Web Uygulamalarında Log Bütünlüğü ve Anomali Tespit Sistemi**

İki kişilik Web Uygulama Güvenliği dersi projesi. Teslim hedefi: **14 Aralık 2026** (kullanıcının bildirdiği güncel tarih).

GitHub: [emirhanok1/LogGuard](https://github.com/emirhanok1/LogGuard) — özel depo.

## Mevcut durum

**Faz 1: kapsam, sözleşmeler ve çalışan başlangıç iskeleti.** Kimlik doğrulama, zafiyetli silme işlevi, collector ve kriptografik doğrulayıcı henüz uygulanmadı. Bu depodaki örnek olaylar sentetiktir; deney başarısı veya tespit oranı olarak sunulamaz.

Amaç: uygulama denetim kayıtlarının eksik yetkilendirme nedeniyle silinmesini kontrollü laboratuvarda göstermek; aynı işlevi düzeltmek ve kabul edilmiş kayıtların sonradan değiştirilmesini/silinmesini saptayan bir mekanizma geliştirmek.

## Hızlı başlangıç (PowerShell, Python 3.11+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m logguard
```

Başlangıç sunucusu yalnızca `http://127.0.0.1:5000/` üzerinde çalışır. `/health` JSON durumunu verir; `/` mevcut fazı gösterir. Hata ayıklama modu kapalıdır. Sanal ortamı etkinleştirmek veya PowerShell yürütme politikasını değiştirmek gerekmez.

`requirements-lock.txt` doğrulanan Python 3.11 / Windows paket sürümlerini sabitler; `pyproject.toml` geliştirme için izin verilen aralıkları tanımlar. Bu liste hash kilidi değildir. Farklı Python sürümlerinde uyumluluk ayrıca kontrol edilir.

## Belgeler

| Belge | İçerik |
| --- | --- |
| [Kapsam ve isterler](docs/01-kapsam-ve-isterler.md) | İster–faz–kanıt eşleştirmesi, kapsam sınırı |
| [Tehdit modeli ve akışlar](docs/02-tehdit-modeli.md) | Web bağlantısı, T1070 gerekçesi, saldırı ve savunma şeması |
| [Mimari kararlar](docs/03-mimari-kararlar.md) | Güven alanları, HMAC ve checkpoint sözleşmesi |
| [Ortak olay sözleşmesi](docs/04-olay-sozlesmesi.md) | Alanlar, kanonik kodlama ve aktarım sınırı |
| [Fazlar ve iş devri](docs/05-fazlar-ve-is-devri.md) | Sorumlular, bitiş ölçütleri ve devir kaydı |
| [Deney planı](docs/06-deney-plani.md) | Henüz çalıştırılmamış karşılaştırmalı deneyler |
| [Kaynakça](docs/07-kaynakca.md) | Birincil kaynaklar, sürüm/taslak ayrımı |
| [Rapor iskeleti](docs/08-rapor-iskeleti.md) | Rapor ve sunum için kanıt yerleri |
| [Faz 1 doğrulama](docs/09-faz1-dogrulama.md) | Gerçek kontroller ve kalan işler |

## Dizinler

```text
src/logguard/       # Başlangıç Flask uygulaması ve olay sözleşmesi
contracts/         # JSON Schema
examples/          # Sentetik, açıkça etiketlenmiş örnekler
tests/             # İskelet ve olay sözleşmesi testleri
docs/              # Tasarım, rapor ve devir belgeleri
evidence/          # Gelecek deneylerin kayıt düzeni
```

## Ortak çalışma

`main` çalışan durumu tutar. Küçük çalışma dalları ve açıklayıcı commit'ler kullanın. Göreve başlamadan `docs/05-fazlar-ve-is-devri.md` dosyasını okuyun; bitirince test sonuçlarını ve sıradaki işi yazın. Arkadaşın GitHub kullanıcı adı bilinmediğinden henüz davet gönderilmedi.

Bu eğitim laboratuvarı gerçek kullanıcı verileri, kurum sistemleri veya üretim ortamları için hazırlanmış bir ürün değildir. Anahtarlar, yerel veritabanları ve ham çalışma kayıtları sürüm kontrolüne alınmaz. Lisans seçimi ekip kararı olarak açık bırakıldı.
