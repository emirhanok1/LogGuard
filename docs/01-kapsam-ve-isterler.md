# Kapsam ve isterler

## Sabit proje tanımı

Başlık: **LogGuard: MITRE ATT&CK T1070 Kapsamında Web Uygulamalarında Log Bütünlüğü ve Anomali Tespit Sistemi**.

Araştırma sorusu: Web uygulaması denetim kayıtlarının yetkisiz silinmesi olay görünürlüğünü nasıl azaltır; aynı işlevin düzeltilmesi ve ayrı kayıt koruması hangi müdahaleleri engeller veya tespit eder?

Zafiyet: kayıt silme işlevinde işlem düzeyindeki sunucu tarafı yetkilendirme yoktur. Kimliği doğrulanmış sıradan kullanıcı, silememesi gereken kaydı silebilir. Tasarım etiketi CWE-862; T1070 zafiyetin adı değil, iz gizleme davranışıdır [S1, S2].

Kaynak isterler kullanıcının sağladığı ders PDF'sinin 4, 6 ve 7. sayfalarından alınmıştır. PDF bu depoya yüklenmemiştir. Belgede teslim 04.12.2026 olarak geçse de teslim önce 14.12.2026'ya, ardından **18.12.2026**'ya ertelendi (kullanıcı bildirimi, 9 Aralık). Sunum günü henüz ayrıca doğrulanmadı. Öğretim elemanından konu onayı alındığı varsayılmaz.

## İster–kanıt matrisi

| ID | Ders isteri | Karşılık | Faz | Gerekli kanıt | Şimdiki durum |
| --- | --- | --- | --- | --- | --- |
| R01 | Web ile doğrudan ilgili ATT&CK tekniği | Web audit silme, üst teknik T1070 | 1–2 | Gerekçe ve HTTP üzerinden yerel demo | Gerekçe ve gerçek demo var; konu onayı varsayılmaz |
| R02 | Zafiyetli örnek / PoC | İşlem yetkisi eksik silme işlevi | 2 | Kod + sıradan test kullanıcısının sonucu | Faz 2'de uygulandı, E01 geçti |
| R03 | Saldırgan nasıl gizli kalır? | Bilinen bir olayın audit görünümünden kaldırılması | 2 | Aynı event_id için önce/sonra + kalan izler | 9 Aralık'ta düzeltildi: silme loglanmaz (CWE-778); hedef denetçi görünümünden iz bırakmadan kalkar, yalnızca sunucu erişim günlüğünde iz kalır (E01) |
| R04 | Düzeltilmiş kod | Aynı uç noktada sunucu yetkilendirmesi | 3 | Kod diff'i, ret cevabı, ret kaydı | Faz 3'te uygulandı; E02 geçti (docs/11) |
| R05 | Sistem seviyesinde önlem | Ayrı collector, depo izinleri, checkpoint | 3–4 | İzin deneyi + mimari sınırlar | Dosya-sistemi izin katmanı (E10-light) ve collector HMAC zinciri/checkpoint/doğrulayıcı (E03–E09, docs/12) ve canlı web → collector alımı + karşılaştırma (E11, 9 Aralık) uygulandı; OS-hesabı ayrımı yapılmadı |
| R06 | Güvensiz → saldırı → güvenli | Demo ve raporun ana sırası | 2–6 | Aynı işlemle karşılaştırma | Kapandı: E01 → E02 → E11 ana tablosu (docs/13 bölüm 1) |
| R07 | Akış şeması ve ekran/kod | docs/02 şemaları + deney görselleri | 1–6 | Mermaid veya eşdeğeri ve gerçek görseller | Mermaid şemaları (docs/02, docs/12) ve kod var; güncel tarayıcı ve terminal ekranları `evidence/phase6-screens/` (18 Aralık) |
| R08 | Akademik kaynakça | docs/07, kaynaklara yakın atıf | Tüm fazlar | Birincil bağlantılar ve tutarlı biçim | Başlangıç kaynakçası var |
| R09 | Doğru terminoloji ve yönetim analizi | Önleme/tespit ayrımı, olay müdahalesi | 5–6 | Sonuç ve sınırlılıklar | TP/FP/FN, önleme/tespit ve kör noktalar ölçüldü (docs/13); olay müdahalesi Faz 6 |
| R10 | Rapor + sunum | docs/08 üzerinden hazırlanacak | 6 | Nihai iki teslim | Henüz yok |

## Çekirdek ve ekler

Çekirdek: user/auditor rolleri, küçük web uygulaması, eksik yetkilendirme örneği ve düzeltmesi, ayrı collector, HMAC zinciri ve güvenilir checkpoint, açıklanabilir bütünlük/sıra uyarıları, karşılaştırmalı deney, rapor ve sunum.

Başlık nedeniyle temel anomali tespiti tutulur; makine öğrenmesi gerekmez. İleri panel, istatistiksel model, dış imzalama servisi, HSM, Kafka, Elasticsearch, SIEM ve bulut dağıtımı kapsam dışıdır. Kalıcı kuyruk ve ayrıntılı saklama iş akışı ancak çekirdek bittikten sonra değerlendirilir.

Başarı: zafiyetli sürümde bilinen kaydın kaybolması; güvenli sürümde aynı kullanıcının reddedilmesi; ayrı bütünlük deneylerinde tanımlı müdahalenin bulunması; normal senaryolardaki yanlış alarmların raporlanması. Faz 2'de yalnızca ilk sonuç ölçüldü; [Faz 2 kanıtları](10-faz2-uygulama-ve-kanit.md).

Kaynak anahtarları: [kaynakça](07-kaynakca.md).
