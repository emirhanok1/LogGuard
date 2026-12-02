# Kapsam ve isterler

## Sabit proje tanımı

Başlık: **LogGuard: MITRE ATT&CK T1070 Kapsamında Web Uygulamalarında Log Bütünlüğü ve Anomali Tespit Sistemi**.

Araştırma sorusu: Web uygulaması denetim kayıtlarının yetkisiz silinmesi olay görünürlüğünü nasıl azaltır; aynı işlevin düzeltilmesi ve ayrı kayıt koruması hangi müdahaleleri engeller veya tespit eder?

Zafiyet: kayıt silme işlevinde işlem düzeyindeki sunucu tarafı yetkilendirme yoktur. Kimliği doğrulanmış sıradan kullanıcı, silememesi gereken kaydı silebilir. Tasarım etiketi CWE-862; T1070 zafiyetin adı değil, iz gizleme davranışıdır [S1, S2].

Kaynak isterler kullanıcının sağladığı ders PDF'sinin 4, 6 ve 7. sayfalarından alınmıştır. PDF bu depoya yüklenmemiştir. Belgede teslim 04.12.2026 olarak geçse de kullanıcı 14.12.2026 olarak güncelledi. Sunum günü henüz ayrıca doğrulanmadı. Öğretim elemanından konu onayı alındığı varsayılmaz.

## İster–kanıt matrisi

| ID | Ders isteri | Karşılık | Faz | Gerekli kanıt | Şimdiki durum |
| --- | --- | --- | --- | --- | --- |
| R01 | Web ile doğrudan ilgili ATT&CK tekniği | Web audit silme, üst teknik T1070 | 1–2 | Gerekçe ve HTTP üzerinden yerel demo | Gerekçe yazıldı; demo yok |
| R02 | Zafiyetli örnek / PoC | İşlem yetkisi eksik silme işlevi | 2 | Kod + sıradan test kullanıcısının sonucu | Planlandı |
| R03 | Saldırgan nasıl gizli kalır? | Bilinen bir olayın audit görünümünden kaldırılması | 2 | Aynı event_id için önce/sonra + kalan izler | Planlandı |
| R04 | Düzeltilmiş kod | Aynı uç noktada sunucu yetkilendirmesi | 3 | Kod diff'i, ret cevabı, ret kaydı | Planlandı |
| R05 | Sistem seviyesinde önlem | Ayrı collector, depo izinleri, checkpoint | 3–4 | İzin deneyi + mimari sınırlar | Tasarlandı; uygulanmadı |
| R06 | Güvensiz → saldırı → güvenli | Demo ve raporun ana sırası | 2–6 | Aynı işlemle karşılaştırma | Planlandı |
| R07 | Akış şeması ve ekran/kod | docs/02 şemaları + deney görselleri | 1–6 | Mermaid veya eşdeğeri ve gerçek görseller | Şema var; ekran kanıtı yok |
| R08 | Akademik kaynakça | docs/07, kaynaklara yakın atıf | Tüm fazlar | Birincil bağlantılar ve tutarlı biçim | Başlangıç kaynakçası var |
| R09 | Doğru terminoloji ve yönetim analizi | Önleme/tespit ayrımı, olay müdahalesi | 5–6 | Sonuç ve sınırlılıklar | Taslak |
| R10 | Rapor + sunum | docs/08 üzerinden hazırlanacak | 6 | Nihai iki teslim | Henüz yok |

## Çekirdek ve ekler

Çekirdek: user/auditor rolleri, küçük web uygulaması, eksik yetkilendirme örneği ve düzeltmesi, ayrı collector, HMAC zinciri ve güvenilir checkpoint, açıklanabilir bütünlük/sıra uyarıları, karşılaştırmalı deney, rapor ve sunum.

Başlık nedeniyle temel anomali tespiti tutulur; makine öğrenmesi gerekmez. İleri panel, istatistiksel model, dış imzalama servisi, HSM, Kafka, Elasticsearch, SIEM ve bulut dağıtımı kapsam dışıdır. Kalıcı kuyruk ve ayrıntılı saklama iş akışı ancak çekirdek bittikten sonra değerlendirilir.

Başarı: zafiyetli sürümde bilinen kaydın kaybolması; güvenli sürümde aynı kullanıcının reddedilmesi; ayrı bütünlük deneylerinde tanımlı müdahalenin bulunması; normal senaryolardaki yanlış alarmların raporlanması. Hiçbiri Faz 1'de ölçülmüş sonuç değildir.

Kaynak anahtarları: [kaynakça](07-kaynakca.md).
