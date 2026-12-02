# Rapor ve sunum iskeleti

Bu dosya nihai rapor değildir. Kod, ekran görüntüsü ve deney bölümleri uygulandıktan sonra doldurulur.

## 1. Özet ve amaç

Problem, araştırma sorusu, iki kişilik katkı ve kapsam. Deney yapılmadan başarı iddiası yazılmaz.

## 2. Teknik seçimi ve web bağlantısı

T1070 üst teknik gerekçesi, güncel/tarihsel taktik adı, nesne sürümü, CWE-862 ayrımı ve web audit yönetimi bağı. docs/02 ve S1–S2 kaynakları.

## 3. Laboratuvar ve tehdit modeli

Aktörler, kullanıcı rolleri, başlangıç yetkileri, mimari, kullanılan yazılım sürümleri ve test verisi. Erişim ayrımı uygulandıysa kanıtı; uygulanmadıysa sınırlılığı.

## 4. Güvensiz uygulama

Faz 2'de: ilgili gerçek fonksiyon, eksik yetki kontrolünün açıklaması, sentetik hedef kayıt ve başlangıç durumu.

## 5. İz gizleme senaryosu

Saldırı akış şeması, aynı hedef event_id'nin önce/sonra kanıtı, hangi görünürlüğün azaldığı ve hangi izlerin kalabildiği. Tam görünmezlik iddiası yok.

## 6. Güvenli uygulama ve sistem önlemleri

Aynı işlevin gerçek diff'i, güvenli isteğin sonucu, ret kaydı; ayrı collector, depo/anahtar izinleri. Önleme ile sonradan tespit ayrı anlatılır.

## 7. Bütünlük ve anomali tasarımı

Uygulanmış zarf biçimi ve HMAC mesajı, sıra atama, checkpoint protokolü, bozulma uyarıları, güven varsayımları. Kaynak önerisiyle proje tasarımı ayrılır.

## 8. Deneyler ve bulgular

docs/06 test ID'leri, ortam/sürüm, beklenen-gerçekleşen tablo, gerçek ekranlar, normal kullanım yanlış alarmları. Ölçüm yöntemi olmadan tespit süresi verilmez.

## 9. Olay nasıl yönetilmeli?

Uyarıda: ilgili log ve checkpoint kopyasını koru; dosya özetleri, zaman ve commit'i kaydet; erişimi kısıtla; yetkilendirme/izin/anahtar ihlalini araştır; güvenilir referansla geri dön. HMAC anahtarı kanıt ekranlarına veya genel klasöre kopyalanmaz. Anahtar döndürme yalnızca olay gerekçelendiriyorsa yapılır; yeni zincir eski zincirin ihlalini gizlemez. Salt okunur klasör tek başına adli kanıt zinciri garantisi sayılmaz.

## 10. Sınırlılıklar ve sonuç

Ele geçirilmiş kaynak yanlış olay üretebilir; toplanmadan önce kayıp olabilir; bütün güven alanları ele geçirilirse garanti yok; küçük laboratuvar bulguları üretime genellenemez. Sonuçlar araştırma sorusuna kanıt üzerinden cevap verir.

## 11. Kaynakça ve ekler

docs/07, kurulum yönergesi, test çıktıları ve iki kişinin gerçek katkı tablosu.

## Sunum akışı önerisi

1. Problem, ister ve T1070 bağlantısı.
2. Tehdit modeli ve saldırı şeması.
3. Güvensiz kod ve kayıt kaybı demosu.
4. Aynı kodun düzeltilmesi ve engellenen istek.
5. Bağımsız bütünlük müdahalesi ve uyarı.
6. Sonuç tablosu, sistem önlemleri ve sınırlılıklar.

Slayt sayısı/süresi ders yönergesinde doğrulanmadı; bu liste zorunlu slayt sayısı değildir.
