# Fazlar ve iş devri

İsimler henüz alınmadığı için A = bu çalışmayı başlatan kişi; B = arkadaşı. Sırayla devralma esas; istenirse B, Faz 1 sözleşmesine göre bağımsız doğrulayıcı geliştirebilir. Paralel çalışma zorunlu değil.

| Faz | Sorumlu | Bitiş ölçütü | Durum |
| --- | --- | --- | --- |
| 1. Kapsam, kaynaklar ve temel kurulum | A | Belgeler + sözleşme + çalışan iskelet + doğrulama | Hazır; sonuçlar docs/09'da |
| 2. Güvensiz uygulama ve PoC | A | Sentetik olay üretimi ve yetkisiz silme kanıtı | Başlamadı |
| 3. Güvenli işlev ve sistem koruması | B | Aynı isteğe ret, kod diff'i, erişim ayrımı kanıtı | Başlamadı |
| 4. Bütünlük ve temel anomali | B → A | Zincir/checkpoint doğrulama, entegrasyon | Başlamadı |
| 5. Karşılaştırmalı deney | A + B | Gerçek sonuçlar ve tekrar kurulabilir kanıtlar | Başlamadı |
| 6. Rapor ve sunum | A + B | İster matrisi kapanmış teslim paketi | Başlamadı |

Her fazda rapor notu ve kaynakça güncellenir. Ekran görüntüsü kod çalıştırılırken alınır; sonradan sonuç uydurulmaz. Faz 1 şeması saldırı akış şemasıdır; faz listesi bunun yerine geçmez.

## Faz 2'nin ilk çalışma paketi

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

## İlk devir

- Tamamlanan: kapsam, tehdit modeli, şemalar, kaynakça, rapor/deney planı, Flask iskeleti, sözleşme testleri.
- Gerçek doğrulama sonucu: docs/09-faz1-dogrulama.md.
- Sıradaki iş: yukarıdaki Faz 2 paketi; henüz başlamadı.
- GitHub: gerçek depo ve aktarım durumu README/teslim mesajında doğrulanır; bağlantı varsayılmaz.
- B'nin GitHub hesabı bilinmiyor; ortak erişim daveti gönderilmedi. Kullanıcı adı geldiğinde ayrıca yapılacak.
