# Faz 2: güvensiz web uygulaması ve kontrollü iz gizleme

Durum: **yerel laboratuvar uygulaması ve E01 deneyi tamamlandı**. Tarih: 2 Aralık 2026. Faz 3 güvenli uygulama ve Faz 4 collector/HMAC koruması henüz yoktur.

## 1. Zafiyetin kesin tanımı

**Kimliği doğrulanmış sıradan kullanıcı, web uygulamasının kayıt yönetimi işlevinde sunucu tarafı işlem yetkilendirmesi eksik olduğu için uygulama denetim kaydını silebilmektedir (CWE-862).**

Kod: [web.py](../src/logguard/web.py), `delete_audit_log`. İşlev oturum ve CSRF kontrolünden geçer, yalnızca açıkça seçilen `vulnerable` modunda çalışır; fakat bu modda işlemin rol/yetki kontrolü kasıtlı olarak yoktur. Veritabanı sorguları parametrelidir; hedeflenen açık SQL injection değildir.

Gerçek işlevin ilgili bölümü:

```python
with connection:
    record_event("AUDIT_DELETE_REQUESTED", f"audit:{log_id}", "REQUESTED", actor_id=g.user["id"], commit=False)
    connection.execute("DELETE FROM audit_logs WHERE id=?", (log_id,))
    record_event("AUDIT_DELETE_SUCCEEDED", f"audit:{log_id}", "SUCCESS", actor_id=g.user["id"], commit=False)
```

Bu parça tek başına bağımsız çalışan PoC değildir; mod, oturum ve CSRF kontrolleri aynı dosyada yukarıdadır. Eksik olan işlem yetkilendirmesi Faz 3'te aynı işlev üzerinde düzeltilecek. [S2–S3](07-kaynakca.md).

## 2. Uygulanan parçalar

- SQLite `users`, `audit_logs`, sahiplik/mod işareti ve oturum sürümü tabloları.
- `lab_user` / user ve `lab_auditor` / auditor sentetik hesapları; Werkzeug parola hash'leri.
- Giriş/çıkış, oturum yenileme, CSRF kontrolü; rol her istekte sunucu veritabanından yüklenir.
- Korunan örnek rapor: user 403 alır ve ACCESS_DENIED olayı üretilir; auditor okuyabilir.
- Normal kullanıcıya kendi olaylarını, denetçiye tüm sentetik olayları gösteren API ve arayüz.
- Tek kayıt için güvensiz DELETE işlevi; yalnızca kendi laboratuvar veritabanına bağlıdır.
- Varsayılan baseline modunda deney kapalı; farklı modlar ayrı dosya ve cookie adı kullanır.
- Loopback IP sınırı, güvenilir Host listesi, gövde boyutu sınırı ve kapalı debug modu.
- İşaretlenmemiş mevcut veritabanını sahiplenmeyen, dosya silmek yerine seçilen sentetik tabloları sıfırlayan CLI.

Bu kontroller üretim güvenlik denetimi değildir. HTTP yereldir; cookie Secure işareti yoktur. Üretim dağıtımı, kayıtlı kullanıcı açma veya dış hedef desteği yoktur.

## 3. Ölçülen E01: HTTP → API → SQLite

Komut (proje sanal ortamında):

```powershell
.\.venv\Scripts\python.exe scripts/run_phase2_e01.py
```

Betik kendi geçici portlu loopback sunucusunu ve yeni, sentetik instance verisini kullanır; harici hedef veya veritabanı parametresi kabul etmez. Sunucuyu iş sonunda kapatır. Kaynak fingerprint'i ve ölçüm zamanı [result.json](../evidence/phase2-e01/result.json) içinde tutulur.

| Sınır | Ölçülen sonuç | Kanıt |
| --- | --- | --- |
| Test kullanıcısı girişi | HTTP 200; rol user | E01 result.json |
| Korunan rapor isteği | HTTP 403; ACCESS_DENIED event_id | before.json |
| Silme öncesi hedef | API'de var; SQLite sorgusunda 1 kayıt | before.json + DB sayımı |
| Aynı user ile silme | HTTP 200 | result.json |
| Silme sonrası hedef | API'de yok; SQLite sorgusunda 0 kayıt | after.json + DB sayımı |
| Kalan izler | AUDIT_DELETE_REQUESTED ve AUDIT_DELETE_SUCCEEDED var | after.json |
| Görünür toplam | 2 → 3 | İki olay eklendi, hedef olay çıkarıldı |
| Çıkış sonrası audit erişimi | HTTP 401 | result.json |

Bu, hedef olayın uygulama audit görünümünden kaldırılmasının kanıtıdır. Silme işleminin kendisi ve HTTP erişim izleri kalabilir. Tam görünmezlik, saldırganın bulunamadığı veya bütün sistemde kanıt kalmadığı iddia edilmez. T1070 eşleştirmesi bu seçici iz azaltma davranışı için yapılır [S1].

## 4. Ayrı tarayıcı doğrulaması

Uygulama tarayıcıda açıldı; formdan giriş → korunan raporda 403 → hedef audit satırının görülmesi → silme düğmesi/onay → yenileme sonrası hedef satırın yokluğu → çıkış akışı uygulandı. Son çalıştırmada tarayıcı konsolunda hata veya uyarı görülmedi. Dar görünümde alanlar alt alta gösterilerek olay kimliğinin okunması sağlandı; masaüstü boyutu ayrıca test edilmedi.

- [Silme öncesi gerçek ekran](../evidence/phase2-browser/before.jpg)
- [Silme sonrası gerçek ekran](../evidence/phase2-browser/after.jpg)
- [Tarayıcı deneyi özeti](../evidence/phase2-browser/result.json)

Tarayıcı deneyi ile betik deneyi ayrı çalıştırmalardır; hedef event_id'leri birbiriyle karıştırılmamalıdır. Ekranlar şema veya tasarım maketi değildir.

## 5. Otomatik doğrulama

**47 pytest testi geçti.** Testler olay sözleşmesine ek olarak giriş başarısı/başarısızlığı, parola hash'leri, CSRF ve token yenilenmesi, rolün cookie'den alınmaması, audit okuma ayrımı, hedef kaydın gerçekten kaybolması, silme izlerinin kalması, varsayılan modda silmenin kapalı olması, loopback/Host sınırı, eksik/büyük kayıt kimliği, çıkış ve güvenli kapsamlı reset davranışını kontrol eder.

İlk çalıştırmada 45 geçti, 2 başarısızdı: güvenilmeyen Host hata sayfasının URL üretimi ve CLI uygulama bağlamı. Hata yanıtı ve CLI bağlamı düzeltildi; iki regresyon ve ardından tüm testler geçti. `pip check` temizdir. Bu testler HMAC veya collector testleri değildir.

Paket wheel olarak da oluşturuldu; şema, HTML şablonları ve CSS/JS kaynaklarının pakette bulunduğu kontrol edildi. Yerel belge bağlantılarında kırık bağlantı bulunmadı. E01 kaydındaki kaynak SHA-256 değeri, son uygulama/deney kaynaklarıyla eşleştirildi.

## 6. İster durumu ve devir

R02 zafiyetli örnek ve R03 iz gizleme senaryosu için çalışan kod ve ölçülmüş kanıt vardır. R01 web bağlantısı HTTP işleviyle somutlaşmıştır; öğretim elemanının konu onayı varsayılmaz. R07 için akış şemaları, kod ve gerçek Faz 2 ekranları bulunur.

R04 güvenli kod, R05 sistem önlemleri, güvenli sürüm karşılaştırması, kriptografik bütünlük, nihai rapor ve sunum henüz tamamlanmadı. `baseline` deneyin kapalı olduğu başlangıçtır; güvenli sürüm kanıtı olarak kullanılmaz.

Faz 3'te aynı user ve aynı işlem [istek şablonu](../evidence/phase2-request-template.json) ile karşılaştırılacak. Aktif cookie/CSRF yeniden elde edilir; kaydedilip paylaşılmaz. Ardından ret olayının korunması ve ayrı collector deposuna erişim izinleri kanıtlanacak. Kaynaklar: [başlangıç kaynakçası](07-kaynakca.md).
