# Deney kanıtları

Faz 2'de yerel uygulama deneyi yapıldı. `phase2-e01/` gerçek loopback HTTP ve SQLite önce/sonra verisini; `phase2-browser/` ayrı tarayıcı deneyinin gerçek JPEG görüntülerini ve sonucunu içerir. İki çalıştırmanın olay kimlikleri farklıdır. `examples/` hâlâ yalnızca sentetik şema örneğidir; kriptografik bütünlük deneyi henüz yoktur.

`python scripts/run_phase2_e01.py` yalnızca kendi başlattığı loopback sunucusunda çalışır, yeni bir sentetik veritabanı oluşturur ve E01 JSON kanıtlarını yeni çalıştırmayla değiştirir. Tarayıcı görüntülerini değiştirmez. Hedef olayın kaybolduğu, silme izlerinin kaldığı ve toplam sayının 2'den 3'e çıktığı ölçülmüştür.

Faz 3'te güvenli sürüm ölçüldü. `phase3-e02/` aynı isteğin güvenli moda gönderildiği gerçek loopback HTTP ve SQLite önce/sonra verisini içerir: silme HTTP 403 `audit_delete_denied` alır, hedef kayıt korunur (SQLite'ta 1→1) ve `AUDIT_DELETE_DENIED` olayı yazılır. `phase3-e10/` erişim-ayrımının dosya-sistemi katmanını içerir: web kimliği kilitli collector deposuna yazamaz (`EACCES`) ve web config'de collector anahtarı yoktur. E10 tek kullanıcılı makinede dosya izinleriyle sınırlıdır; tam OS-hesabı ayrımı ve HMAC zinciri Faz 4'tedir. `python scripts/run_phase3_e02.py` ve `python scripts/run_phase3_e10.py` yalnızca kendi yerel/sentetik verisini kullanır.

Faz 5'te her E-ID için: varyant, git commit'i, aktör yetkileri, başlangıç durumu, işlem, HTTP/CLI sonucu, önce/sonra hedef event_id, doğrulama çıktısı ve gerçek görseller kaydedilir. Parola, cookie, token, anahtar veya kişisel veri eklenmez. Ham runtime dosyaları varsayılan olarak Git'e alınmaz; paylaşılacak kanıtlar ayrıca gözden geçirilir.
