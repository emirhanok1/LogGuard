# Faz 1 doğrulama kaydı

Bu dosya Faz 1'in `26f7071` commit'indeki tarihsel kaydıdır. Güncel Faz 2 sonucu için [Faz 2 doğrulaması](10-faz2-uygulama-ve-kanit.md) kullanılır.

Tarih: **2 Aralık 2026**. Ortam: Windows, Python **3.11.9**, Flask **3.1.3**, jsonschema **4.26.0**, pytest **9.2.0**.

| Kontrol | Gerçek sonuç |
| --- | --- |
| Sanal ortam ve editable proje kurulumu | Tamamlandı |
| `python -m pytest` (proje sanal ortamında) | **20 passed** |
| `python -m pip check` | **No broken requirements found** |
| Yerel Markdown bağlantıları | Kırık bağlantı yok |
| İki şema kopyası | Eşitlik testi geçti |
| Kaynak olaya eklenen seq/tag alanları | Reddetme testleri geçti |
| Geçersiz takvim tarihi / UTC biçimi | Reddetme testleri geçti |
| Kararlı JSON ve kaçırılmış satır sonu | Anahtar sırası bağımsızlık ve tek satır testleri geçti |
| Flask test istemcisi: `/`, `/health` | Yanıt testleri geçti; gerçek tarayıcı testi yapılmadı |
| Saldırı uç noktası | Faz 1'de yok; 404 kontrolü geçti |
| GitHub deposu | `emirhanok1/LogGuard` özel olarak oluşturuldu |

İlk çalıştırmada isteğe bağlı tarih format denetleyicisine bağımlılık nedeniyle geçersiz tarih kabul edildi (17 geçti, 1 başarısız). Takvim doğrulaması açıkça eklendi, tarih sözdizimi daraltıldı ve iki ek regresyon örneğiyle 20 test geçti.

Standart çevrim içi pip kurulumları bu ortamda takıldı; iptal edildi. Paketler resmî PyPI API'sinden indirildi, indirilen wheel'lerin SHA-256 değerleri PyPI dosya metadatasıyla karşılaştırıldı ve yerel wheel dizininden kuruldu. Wheel önbelleği depoya eklenmedi. Kurulan sürümler requirements-lock.txt'de kaydedildi.

## Faz 1 çıkış kontrolü

- [x] Kapsam, zorunlu isterler ve ekler ayrıldı.
- [x] T1070 davranışı ve CWE-862 zafiyeti ayrıldı; web bağlantısı yazıldı.
- [x] Saldırı ve savunma akışları eklendi.
- [x] Güven sınırları, collector/HMAC ve checkpoint sorumlulukları yazıldı.
- [x] Ortak kaynak olay şeması ve örneği doğrulandı.
- [x] Çalışan başlangıç uygulaması ve kurulum yönergesi hazırlandı.
- [x] Kaynakça ve rapor iskeleti başlatıldı.
- [x] Faz 2 iş paketi ve devir notu hazırlandı.

Faz 2–6 özellikleri uygulanmadı. Öğretim elemanı konu onayı, arkadaşın GitHub hesabı/erişimi ve sunum günü hâlâ doğrulanmadı. GitHub aktarımı son commit ve remote HEAD eşitliğiyle teslim sırasında ayrıca doğrulanır.
