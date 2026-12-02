# Deney kanıtları

Faz 2'de yerel uygulama deneyi yapıldı. `phase2-e01/` gerçek loopback HTTP ve SQLite önce/sonra verisini; `phase2-browser/` ayrı tarayıcı deneyinin gerçek JPEG görüntülerini ve sonucunu içerir. İki çalıştırmanın olay kimlikleri farklıdır. `examples/` hâlâ yalnızca sentetik şema örneğidir; kriptografik bütünlük deneyi henüz yoktur.

`python scripts/run_phase2_e01.py` yalnızca kendi başlattığı loopback sunucusunda çalışır, yeni bir sentetik veritabanı oluşturur ve E01 JSON kanıtlarını yeni çalıştırmayla değiştirir. Tarayıcı görüntülerini değiştirmez. Hedef olayın kaybolduğu, silme izlerinin kaldığı ve toplam sayının 2'den 3'e çıktığı ölçülmüştür.

Faz 5'te her E-ID için: varyant, git commit'i, aktör yetkileri, başlangıç durumu, işlem, HTTP/CLI sonucu, önce/sonra hedef event_id, doğrulama çıktısı ve gerçek görseller kaydedilir. Parola, cookie, token, anahtar veya kişisel veri eklenmez. Ham runtime dosyaları varsayılan olarak Git'e alınmaz; paylaşılacak kanıtlar ayrıca gözden geçirilir.
